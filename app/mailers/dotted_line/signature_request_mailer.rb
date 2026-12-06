module DottedLine
  class SignatureRequestMailer < ApplicationMailer
    def completed(signature_request, recipient_email)
      @signature_request = signature_request
      @signers = signature_request.signers.to_a

      if @signature_request.signed_pdf.attached?
        attachments[@signature_request.signed_pdf_filename] = {
          mime_type: "application/pdf",
          content: @signature_request.signed_pdf.download
        }
      end

      if @signature_request.tsa_token.present?
        attachments["#{@signature_request.signed_pdf_filename}.tsr"] = {
          mime_type: "application/timestamp-reply",
          content: @signature_request.tsa_token
        }
      end

      mail(
        to: recipient_email,
        subject: "Completed: #{@signature_request.title}"
      )
    end
  end
end
