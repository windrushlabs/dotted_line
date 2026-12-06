require "base64"
require "digest"
require "openssl"
require "rubygems/package"
require "shellwords"
require "stringio"
require "zlib"

module DottedLine
  class VerificationBundle
    attr_reader :signature_request

    def initialize(signature_request)
      @signature_request = signature_request
    end

    def filename
      base = signature_request.original_pdf.attached? ? File.basename(signature_request.original_pdf.filename.to_s, ".*") : "package-#{signature_request.id}"
      "#{base}-verification-bundle.tar.gz"
    end

    def checksums_filename
      "#{signature_request.signed_pdf_filename}.sha256"
    end

    def manifest_json
      signature_request.package_manifest_json.to_s
    end

    def standalone_checksums_text
      "#{signature_request.signed_sha256}  #{signature_request.signed_pdf_filename}\n"
    end

    def checksums_text
      lines = []
      if signature_request.signed_sha256.present?
        lines << "#{signature_request.signed_sha256}  #{signature_request.signed_pdf_filename}"
      end
      bundle_entries.each do |name, bytes|
        lines << "#{Digest::SHA256.hexdigest(bytes)}  #{name}"
      end
      "#{lines.join("\n")}\n"
    end

    def verify_instructions_text
      signed_name = signature_request.signed_pdf_filename
      escaped_signed = Shellwords.escape(signed_name)
      safe_title = signature_request.title.to_s.tr("\r\n", " ")
      lines = [
        "DottedLine Detached Verification Bundle",
        "======================================",
        "Signature Request ID: #{signature_request.id}",
        "Title: #{safe_title}",
        "Audit Chain Head SHA-256: #{signature_request.audit_chain_head_sha256}",
        ""
      ]

      lines << "1. Verify SHA-256 checksums of the signed PDF and bundle files:"
      lines << "   Place #{signed_name} in the same directory as CHECKSUMS.sha256 and run:"
      lines << "   sha256sum -c CHECKSUMS.sha256"
      lines << ""

      if signature_request.tsa_token.present?
        attime = tsr_attime_flag(signature_request.tsa_token)
        lines << "2. Verify RFC 3161 TSA timestamp against your TSA trust store:"
        lines << "   openssl ts -verify -in timestamp.tsr -data #{escaped_signed} -CAfile /path/to/tsa-ca.pem#{attime}"
        lines << ""
      end

      if signature_request.key_signatures.any?
        lines << "3. Verify detached cryptographic key signatures:"
        signature_request.key_signatures.includes(:signing_key).order(:id).each do |ks|
          prefix = "key_signatures/key_signature_#{ks.id}"
          fingerprint = ks.signing_key.fingerprint_sha256.to_s[0, 16]
          meta = [ ks.role, ks.algorithm, "sha256:#{fingerprint}" ]
          meta << "hybrid:#{ks.hybrid_group[0, 8]}" if ks.hybrid_group.present?
          lines << "   # Key ##{ks.signing_key_id} (#{meta.join(', ')})"
          if ks.algorithm == "ed25519"
            lines << "   openssl pkeyutl -verify -pubin -inkey #{prefix}.pub.pem -rawin -in #{prefix}.payload.json -sigfile #{prefix}.sig"
          elsif ks.algorithm.start_with?("ml_dsa_", "slh_dsa")
            lines << "   # Requires OpenSSL 3.5+ with post-quantum support"
            lines << "   openssl pkeyutl -verify -pubin -inkey #{prefix}.pub.pem -rawin -in #{prefix}.payload.json -sigfile #{prefix}.sig"
          elsif %w[rsa_sha256 ecdsa_sha256].include?(ks.algorithm)
            lines << "   openssl dgst -sha256 -verify #{prefix}.pub.pem -signature #{prefix}.sig #{prefix}.payload.json"
          else
            lines << "   # WebAuthn ES256: the passkey signs authenticator data plus the SHA-256 of client data, whose challenge is the SHA-256 of the payload"
            lines << "   { cat #{prefix}.authenticator_data.bin; openssl dgst -sha256 -binary #{prefix}.client_data.json; } | openssl dgst -sha256 -verify #{prefix}.pub.pem -signature #{prefix}.sig"
            lines << "   tr '\\n' ' ' < #{prefix}.client_data.json | grep -q \"\\\"challenge\\\"[[:space:]]*:[[:space:]]*\\\"$(openssl dgst -sha256 -binary #{prefix}.payload.json | openssl base64 -A | tr '+/' '-_' | tr -d '=')\\\"\" && echo \"OK: challenge matches payload\" || echo \"FAIL: challenge does not match payload\""
            lines << "   # Confirm the origin below is your signing site"
            lines << "   tr '\\n' ' ' < #{prefix}.client_data.json | grep -o '\"origin\"[[:space:]]*:[[:space:]]*\"[^\"]*\"'"
          end
          if ks.archive_reseal?
            lines << "   # Confirm this re-seal covers the delivered signed PDF and manifest.json"
            lines << "   tr '\\n' ' ' < #{prefix}.payload.json | grep -q \"\\\"signed_sha256\\\"[[:space:]]*:[[:space:]]*\\\"$(sha256sum < #{escaped_signed} | cut -d' ' -f1)\\\"\" && echo \"OK: re-seal covers the signed PDF\" || echo \"FAIL: re-seal does not cover the signed PDF\""
            lines << "   tr '\\n' ' ' < #{prefix}.payload.json | grep -q \"\\\"package_manifest_sha256\\\"[[:space:]]*:[[:space:]]*\\\"$(sha256sum < manifest.json | cut -d' ' -f1)\\\"\" && echo \"OK: re-seal covers manifest.json\" || echo \"FAIL: re-seal does not cover manifest.json\""
          end
          if ks.tsa_token.present?
            ks_attime = tsr_attime_flag(ks.tsa_token)
            lines << "   openssl ts -verify -in #{prefix}.tsr -data #{prefix}.sig -CAfile /path/to/tsa-ca.pem#{ks_attime}"
          end
        end
        lines << ""
      end

      "#{lines.join("\n")}\n"
    end

    def tar_gz_bytes
      tar_io = StringIO.new(+"", "w+b")

      Gem::Package::TarWriter.new(tar_io) do |tar|
        add_file(tar, "CHECKSUMS.sha256", checksums_text)
        add_file(tar, "VERIFY.txt", verify_instructions_text)
        bundle_entries.each do |name, bytes|
          add_file(tar, name, bytes)
        end
      end

      gz_io = StringIO.new(+"", "w+b")
      Zlib::GzipWriter.wrap(gz_io) { |gz| gz.write(tar_io.string) }
      gz_io.string.b
    end

    private

    def tsr_attime_flag(der_bytes)
      gen_time = OpenSSL::Timestamp::Response.new(der_bytes).token_info&.gen_time
      gen_time ? " -attime #{gen_time.to_i}" : ""
    rescue OpenSSL::Timestamp::TimestampError, OpenSSL::ASN1::ASN1Error
      ""
    end

    def bundle_entries
      @bundle_entries ||= begin
        entries = [ [ "manifest.json", manifest_json.b ] ]
        if signature_request.tsa_token.present?
          entries << [ "timestamp.tsr", signature_request.tsa_token.b ]
        end

        signature_request.key_signatures.includes(:signing_key).order(:id).each do |ks|
          prefix = "key_signatures/key_signature_#{ks.id}"
          entries << [ "#{prefix}.payload.json", ks.payload_json.to_s.b ]
          entries << [ "#{prefix}.sig", Base64.strict_decode64(ks.signature_base64).b ]
          entries << [ "#{prefix}.pub.pem", ks.signing_key.public_key_pem.to_s.b ]
          entries << [ "#{prefix}.cert.pem", ks.signing_key.certificate_pem.to_s.b ] if ks.signing_key.certificate_pem.present?
          if ks.authenticator_data_base64.present?
            entries << [ "#{prefix}.authenticator_data.bin", Base64.strict_decode64(ks.authenticator_data_base64).b ]
          end
          entries << [ "#{prefix}.client_data.json", ks.client_data_json.to_s.b ] if ks.client_data_json.present?
          entries << [ "#{prefix}.tsr", ks.tsa_token.b ] if ks.tsa_token.present?
        end

        entries
      end
    end

    def add_file(tar, name, content)
      bytes = content.to_s.b
      tar.add_file_simple(name, 0o644, bytes.bytesize) { |io| io.write(bytes) }
    end
  end
end
