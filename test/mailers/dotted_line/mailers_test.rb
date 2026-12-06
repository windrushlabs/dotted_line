require "test_helper"

module DottedLine
  class MailersTest < ActionMailer::TestCase
    test "invitation email carries recipient, subject, signing link, and signature request message" do
      signer = dotted_line_signers(:alex)
      raw_token = "secret-raw-token-abc"

      mail = SignerMailer.invitation(signer, raw_token)

      assert_equal [ signer.email ], mail.to
      assert_equal [ "signatures@example.com" ], mail.from
      assert_includes mail.subject, signer.signature_request.title
      assert_includes mail.text_part.body.to_s, "/sign/s/#{raw_token}"
      assert_includes mail.html_part.body.to_s, "/sign/s/#{raw_token}"
      assert_includes mail.text_part.body.to_s, signer.signature_request.message
    end

    test "otp email carries verification code and recipient" do
      signer = dotted_line_signers(:otp_signer)

      mail = SignerMailer.otp_code(signer, "654321")

      assert_equal [ signer.email ], mail.to
      assert_includes mail.text_part.body.to_s, "654321"
      assert_includes mail.html_part.body.to_s, "654321"
    end

    test "completed email attaches signed PDF, tsr token, and includes cryptographic hashes" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf, filename: "contract.pdf")
      attach_sample_pdf(signature_request, :signed_pdf, filename: "contract-signed.pdf")
      signature_request.update!(
        status: "completed",
        completed_at: Time.current.utc,
        original_sha256: "a" * 64,
        signed_sha256: "b" * 64,
        audit_chain_head_sha256: "c" * 64,
        tsa_token: "\x30\x82\x00\x05tsr".b
      )

      mail = SignatureRequestMailer.completed(signature_request, "party@example.com")

      assert_equal [ "party@example.com" ], mail.to
      assert_equal [ "contract-signed.pdf", "contract-signed.pdf.tsr" ], mail.attachments.map(&:filename)
      body = mail.text_part.body.to_s
      assert_includes body, signature_request.original_sha256
      assert_includes body, signature_request.signed_sha256
      assert_includes body, signature_request.audit_chain_head_sha256
    end
  end
end
