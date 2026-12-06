require "digest"
require "rubrik"
require "stringio"

module DottedLine
  module PdfSealers
    class Pkcs7
      SealResult = Data.define(:pdf_bytes, :tsa_token, :pkcs7_signed)

      def seal(pdf_bytes:, signature_request:)
        sealed_bytes = pdf_bytes.b
        pkcs7_signed = false

        cert = DottedLine.configuration.resolved_signing_certificate
        key = DottedLine.configuration.resolved_signing_private_key

        if cert.present? ^ key.present?
          raise ConfigurationError, "Both signing_certificate and signing_private_key must be configured together"
        end

        if cert && key
          sealed_bytes = apply_signature(sealed_bytes, certificate: cert, private_key: key)
          pkcs7_signed = true
        end

        tsa_token = nil

        if (tsa_client = DottedLine.configuration.resolved_tsa_client)
          tsa_token = tsa_client.timestamp_digest(Digest::SHA256.hexdigest(sealed_bytes))
        end

        SealResult.new(pdf_bytes: sealed_bytes, tsa_token:, pkcs7_signed:)
      end

      private

      def apply_signature(pdf_bytes, certificate:, private_key:)
        input = StringIO.new(pdf_bytes)
        output = StringIO.new(+"", "w+b")

        Rubrik::Sign.call(
          input,
          output,
          private_key:,
          certificate:
        )

        output.string.b
      end
    end
  end
end
