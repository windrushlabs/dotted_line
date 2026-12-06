module DottedLine
  class SignerMailer < ApplicationMailer
    def invitation(signer, raw_token)
      @signer = signer
      @signature_request = signer.signature_request
      @signing_url = dotted_line.signing_url(raw_token)

      mail(
        to: @signer.email,
        subject: "Signature requested: #{@signature_request.title}"
      )
    end

    def otp_code(signer, raw_code)
      @signer = signer
      @signature_request = signer.signature_request
      @raw_code = raw_code
      @ttl_minutes = (DottedLine.configuration.otp_ttl / 60).to_i

      mail(
        to: @signer.email,
        subject: "Verification code for #{@signature_request.title}"
      )
    end
  end
end
