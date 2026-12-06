require "test_helper"
require "open3"
require "rubygems/package"
require "tmpdir"
require "zlib"

module DottedLine
  class VerificationBundleTest < ActiveSupport::TestCase
    test "bundle CHECKSUMS.sha256, standalone .sha256, and quoted VERIFY.txt pass with sha256sum and openssl for filenames with spaces" do
      pub, priv = generate_ed25519_keypair
      key = SigningKey.register!(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Ed25519 Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      tsa_cert, tsa_key = generate_test_certificate_and_key
      helper = self
      fake_tsa = Struct.new(:c, :k) do
        define_method(:timestamp_digest) { |hex| helper.build_rfc3161_token(sha256_hex: hex, tsa_cert: c, tsa_key: k) }
      end.new(tsa_cert, tsa_key)
      DottedLine.configure do |config|
        config.tsa_client = fake_tsa
        config.tsa_trust_anchors = [ tsa_cert ]
      end

      pdf_bytes = build_sample_pdf(text: "Spaced Filename Contract")
      request = SignatureRequest.sign_programmatically!(
        pdf: { io: StringIO.new(pdf_bytes), filename: "Acme Contract 2026.pdf", content_type: "application/pdf" },
        title: "Acme Contract 2026",
        signer_name: "Alex",
        signer_email: "alex@example.com",
        signing_key: key,
        private_key: priv
      )

      bundle = VerificationBundle.new(request)
      assert_equal "#{request.signed_sha256}  Acme Contract 2026-signed.pdf\n", bundle.standalone_checksums_text
      assert_includes bundle.verify_instructions_text, "Acme\\ Contract\\ 2026-signed.pdf"
      refute_includes bundle.verify_instructions_text, "--ignore-missing"

      Dir.mktmpdir do |dir|
        File.binwrite(File.join(dir, request.signed_pdf_filename), request.signed_pdf.download)
        File.write(File.join(dir, bundle.checksums_filename), bundle.standalone_checksums_text)

        _, err_standalone, st_standalone = Open3.capture3("sha256sum", "-c", bundle.checksums_filename, chdir: dir)
        assert st_standalone.success?, err_standalone

        Zlib::GzipReader.wrap(StringIO.new(bundle.tar_gz_bytes)) do |gz|
          Gem::Package::TarReader.new(gz) do |tar|
            tar.each do |entry|
              dest = File.join(dir, entry.full_name)
              FileUtils.mkdir_p(File.dirname(dest))
              File.binwrite(dest, entry.read)
            end
          end
        end

        _, err_bundle, st_bundle = Open3.capture3("sha256sum", "-c", "CHECKSUMS.sha256", chdir: dir)
        assert st_bundle.success?, err_bundle
      end
    end

    test "verification bundle exports WebAuthn assertion artifacts" do
      DottedLine.configure do |config|
        config.webauthn_origin = "https://sign.example.test"
        config.webauthn_rp_id = "sign.example.test"
      end

      ec = OpenSSL::PKey::EC.generate("prime256v1")
      alex = dotted_line_signers(:alex)
      webauthn_key = SigningKey.register!(
        owner_name: alex.name,
        owner_email: alex.email,
        label: "Passkey",
        key_type: "webauthn_es256",
        public_key_pem: ec.public_to_pem,
        credential_id: "cred-bundle-1"
      )

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      payload_json = build_signing_payload(alex)
      challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(payload_json), padding: false)
      client_data_json = JSON.generate(type: "webauthn.get", challenge:, origin: "https://sign.example.test")
      auth_data = Digest::SHA256.digest("sign.example.test") + "\x05".b + [ 1 ].pack("N")
      sig = ec.sign("SHA256", auth_data + Digest::SHA256.digest(client_data_json))

      alex.complete_signing!(
        consented: true,
        signing_key: webauthn_key,
        key_signature_base64: Base64.strict_encode64(sig),
        key_payload_json: payload_json,
        authenticator_data_base64: Base64.strict_encode64(auth_data),
        client_data_json:
      )

      entries = {}
      Zlib::GzipReader.wrap(StringIO.new(VerificationBundle.new(request.reload).tar_gz_bytes)) do |gz|
        Gem::Package::TarReader.new(gz) do |tar|
          tar.each { |entry| entries[entry.full_name] = entry.read }
        end
      end

      ks_id = request.key_signatures.first.id
      assert_equal auth_data, entries["key_signatures/key_signature_#{ks_id}.authenticator_data.bin"]
      assert_equal client_data_json, entries["key_signatures/key_signature_#{ks_id}.client_data.json"]

      verify_commands = VerificationBundle.new(request).verify_instructions_text.lines.map(&:strip).select { |line| line.start_with?("{ cat ", "tr ") }
      Dir.mktmpdir do |dir|
        entries.each do |name, bytes|
          dest = File.join(dir, name)
          FileUtils.mkdir_p(File.dirname(dest))
          File.binwrite(dest, bytes)
        end

        outputs = verify_commands.map do |cmd|
          out, err, st = Open3.capture3("bash", "-c", cmd, chdir: dir)
          assert st.success?, "#{cmd}\n#{out}\n#{err}"
          out.strip
        end
        assert_equal [ "Verified OK", "OK: challenge matches payload", %("origin":"https://sign.example.test") ], outputs

        File.write(File.join(dir, "key_signatures/key_signature_#{ks_id}.client_data.json"), JSON.pretty_generate(JSON.parse(client_data_json)).gsub(": ", ":\n"))
        assert_equal [ "OK: challenge matches payload", %("origin": "https://sign.example.test") ], verify_commands[1..].map { |cmd| Open3.capture3("bash", "-c", cmd, chdir: dir).first.strip }

        File.write(File.join(dir, "key_signatures/key_signature_#{ks_id}.payload.json"), "{}")
        out, = Open3.capture3("bash", "-c", verify_commands[1], chdir: dir)
        assert_equal "FAIL: challenge does not match payload", out.strip
      end
    end

    test "VERIFY.txt omits untrusted key labels and includes -attime for historical TSA verification" do
      pub, priv = generate_ed25519_keypair
      key = SigningKey.register!(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Normal\nrm -rf / # injected",
        key_type: "ed25519",
        public_key_pem: pub
      )

      gen_time = 2.hours.ago.utc
      expired_tsa_cert, expired_tsa_key = generate_test_certificate_and_key(not_before: 4.hours.ago, not_after: 1.hour.ago)
      helper = self
      fake_tsa = Struct.new(:c, :k, :gt) do
        define_method(:timestamp_digest) { |hex| helper.build_rfc3161_token(sha256_hex: hex, gen_time: gt, tsa_cert: c, tsa_key: k) }
      end.new(expired_tsa_cert, expired_tsa_key, gen_time)
      DottedLine.configure do |config|
        config.tsa_client = fake_tsa
        config.tsa_trust_anchors = [ expired_tsa_cert ]
      end

      request = SignatureRequest.sign_programmatically!(
        pdf: build_sample_pdf(text: "Historical TSA Test"),
        title: "Historical\nTSA Test",
        signer_name: "Alex",
        signer_email: "alex@example.com",
        signing_key: key,
        private_key: priv
      )

      bundle = VerificationBundle.new(request)
      verify_txt = bundle.verify_instructions_text
      refute_includes verify_txt, "rm -rf"
      assert_includes verify_txt, "-attime #{gen_time.to_i}"

      Dir.mktmpdir do |dir|
        File.binwrite(File.join(dir, request.signed_pdf_filename), request.signed_pdf.download)
        File.binwrite(File.join(dir, "timestamp.tsr"), request.tsa_token)
        File.write(File.join(dir, "tsa-ca.pem"), expired_tsa_cert.to_pem)

        out, err, st = Open3.capture3(
          "openssl", "ts", "-verify",
          "-in", "timestamp.tsr",
          "-data", request.signed_pdf_filename,
          "-CAfile", "tsa-ca.pem",
          "-attime", gen_time.to_i.to_s,
          chdir: dir
        )
        assert st.success?, "#{out}\n#{err}"
      end
    end

    test "VERIFY.txt emits working openssl pkeyutl -verify commands for ML-DSA, SLH-DSA, hybrid pairs, and archive re-seals" do
      skip "Requires OpenSSL 3.5+ post-quantum support" unless SigningKey.post_quantum_supported?

      ed_pub, ed_priv = generate_ed25519_keypair
      ml_pub, ml_priv = generate_pq_keypair("ML-DSA-65")
      slh_pub, slh_priv = generate_pq_keypair("SLH-DSA-SHA2-128s")

      ed_key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Alex Ed25519", key_type: "ed25519", public_key_pem: ed_pub)
      ml_key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Alex ML-DSA-65", key_type: "ml_dsa_65", public_key_pem: ml_pub)
      slh_key = SigningKey.register!(owner_name: "Archiver", owner_email: "archive@example.com", label: "Archive SLH-DSA", key_type: "slh_dsa", public_key_pem: slh_pub)

      request = SignatureRequest.sign_programmatically!(
        pdf: build_sample_pdf(text: "PQ Offline Verification"),
        title: "PQ Offline Verification",
        signer_name: "Alex",
        signer_email: "alex@example.com",
        signing_key: ed_key,
        private_key: ed_priv,
        secondary_signing_key: ml_key,
        secondary_private_key: ml_priv
      )

      request.reseal_archive!(
        signing_key: slh_key,
        private_key: slh_priv,
        actor_email: "archive@example.com"
      )

      bundle = VerificationBundle.new(request.reload)
      verify_txt = bundle.verify_instructions_text

      assert_includes verify_txt, "hybrid:#{request.key_signatures.first.hybrid_group[0, 8]}"
      assert_includes verify_txt, "archive_reseal, slh_dsa_sha2_128s"
      assert_includes verify_txt, "Requires OpenSSL 3.5+ with post-quantum support"

      pkeyutl_commands = verify_txt.lines.map(&:strip).select { |line| line.start_with?("openssl pkeyutl -verify ") }
      assert_equal 3, pkeyutl_commands.size

      Dir.mktmpdir do |dir|
        File.binwrite(File.join(dir, request.signed_pdf_filename), request.signed_pdf.download)
        Zlib::GzipReader.wrap(StringIO.new(bundle.tar_gz_bytes)) do |gz|
          Gem::Package::TarReader.new(gz) do |tar|
            tar.each do |entry|
              dest = File.join(dir, entry.full_name)
              FileUtils.mkdir_p(File.dirname(dest))
              File.binwrite(dest, entry.read)
            end
          end
        end

        _, err_sum, st_sum = Open3.capture3("sha256sum", "-c", "CHECKSUMS.sha256", chdir: dir)
        assert st_sum.success?, err_sum

        pkeyutl_commands.each do |cmd|
          out, err, st = Open3.capture3(*Shellwords.split(cmd), chdir: dir)
          assert st.success?, "Command failed: #{cmd}\n#{out}\n#{err}"
        end

        reseal_commands = verify_txt.lines.map(&:strip).select { |line| line.start_with?("tr ") }
        run = ->(cmd) { Open3.capture3("bash", "-c", cmd, chdir: dir).first.strip }
        assert_equal [ "OK: re-seal covers the signed PDF", "OK: re-seal covers manifest.json" ], reseal_commands.map(&run)

        reseal_payload_path = File.join(dir, "key_signatures/key_signature_#{request.key_signatures.archive_reseal.sole.id}.payload.json")
        File.write(reseal_payload_path, JSON.pretty_generate(JSON.parse(File.read(reseal_payload_path))).gsub(": ", ":\n"))
        assert_equal [ "OK: re-seal covers the signed PDF", "OK: re-seal covers manifest.json" ], reseal_commands.map(&run)

        File.binwrite(File.join(dir, request.signed_pdf_filename), "substituted PDF")
        assert_equal "FAIL: re-seal does not cover the signed PDF", run.(reseal_commands.first)
      end
    end
  end
end
