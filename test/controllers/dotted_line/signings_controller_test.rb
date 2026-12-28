require "test_helper"

module DottedLine
  class SigningsControllerTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
    end

    test "invalid signing token returns 404" do
      get signing_path("does-not-exist")
      assert_response :not_found
    end

    test "otp signer is gated from document pdf until verifying email otp, then signs and downloads sealed pdf" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf, text: "OTP Protected Contract")
      signature_request.save!

      signer = dotted_line_signers(:otp_signer)
      sig_field = signature_request.fields.create!(signer:, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06)

      signature_request.send_out!(actor_email: "admin@example.com")
      invite_mail = ActionMailer::Base.deliveries.last
      raw_token = invite_mail.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      get signing_path(raw_token)
      assert_response :success
      assert_includes response.body, "Verify Your Email"

      get signing_pdf_path(raw_token)
      assert_response :forbidden

      post signing_otp_path(raw_token)
      assert_redirected_to signing_path(raw_token)
      otp_code = ActionMailer::Base.deliveries.last.text_part.body.to_s[/\b(\d{6})\b/, 1]
      assert otp_code.present?

      post signing_verify_otp_path(raw_token), params: { otp_code: }
      assert_redirected_to signing_path(raw_token)

      get signing_path(raw_token)
      assert_includes response.body, "I agree to conduct this transaction electronically and to sign this document with an electronic signature."
      refute_includes response.body, "ESIGN"

      get signing_pdf_path(raw_token)
      assert_response :success
      assert_equal "application/pdf", response.media_type

      post signing_complete_path(raw_token), params: {
        consented: "1",
        fields: {
          sig_field.id.to_s => { value: signer.name, signature_data: SAMPLE_PNG_DATA_URL }
        }
      }
      assert_redirected_to signing_path(raw_token)
      follow_redirect!
      assert_response :success
      assert_includes response.body, signature_request.reload.signed_sha256

      get signing_signed_pdf_path(raw_token)
      assert_response :success
      assert_equal "application/pdf", response.media_type
    end

    test "signer sees a retryable message when the sms provider fails and keeps an earlier working code" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      sent_code = nil
      provider_down = ->(phone_number:, code:, signer:) { raise Net::ReadTimeout, "AC-provider-account #{phone_number}" }
      provider_up = ->(phone_number:, code:, signer:) { sent_code = code; { delivery_id: "SM1", provider: "twilio" } }
      DottedLine.configure { |c| c.sms_adapter = provider_down }
      signer = dotted_line_signers(:otp_signer)
      signer.update!(auth_mode: "sms_otp", phone_number: "+15551234567")
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      Rails.logger.expects(:error).at_least_once.with { |message| message.exclude?(signer.phone_number) }
      report = assert_error_reported(Net::ReadTimeout) { post signing_otp_path(raw_token) }
      assert_equal signer.id, report.context[:signer_id]
      assert_redirected_to signing_path(raw_token)
      follow_redirect!
      assert_includes response.body, "We couldn&#39;t send your verification code."
      refute_includes response.body, "AC-provider-account"
      assert_includes response.body, "Send Verification Code"
      refute_includes response.body, "6-Digit Verification Code"
      refute_includes signature_request.audit_events.pluck(:event_type), "otp_sent"

      DottedLine.configure { |c| c.sms_adapter = provider_up }
      post signing_otp_path(raw_token)
      DottedLine.configure { |c| c.sms_adapter = provider_down }
      post signing_otp_path(raw_token)
      post signing_verify_otp_path(raw_token), params: { otp_code: sent_code }
      assert_equal "Phone number verified.", flash[:notice]

      DottedLine.configure { |c| c.sms_adapter = nil }
      assert_error_reported(ConfigurationError) { post signing_otp_path(raw_token) }
      refute_includes flash[:alert], "adapter"
    end

    test "signer sees a retryable message when the verification email cannot be sent" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      Mail::TestMailer.any_instance.stubs(:deliver!).raises(Net::SMTPServerBusy, "451 mail.internal.example.com")
      assert_error_reported(Net::SMTPServerBusy) { post signing_otp_path(raw_token) }

      follow_redirect!
      assert_includes response.body, "We couldn&#39;t send your verification code."
      refute_includes response.body, "mail.internal.example.com"
      refute_includes signature_request.audit_events.pluck(:event_type), "otp_sent"
    end

    test "otp signer cannot decline before verifying email" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      post signing_decline_path(raw_token), params: { reason: "Not my document" }

      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.sent?
    end

    test "otp verification unlocks only the browser that verified, before and after completion" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      post signing_otp_path(raw_token)
      otp_code = ActionMailer::Base.deliveries.last.text_part.body.to_s[/\b(\d{6})\b/, 1]
      post signing_verify_otp_path(raw_token), params: { otp_code: }
      get signing_pdf_path(raw_token)
      assert_response :success

      open_session do |other|
        other.get signing_pdf_path(raw_token)
        other.assert_response :forbidden
      end

      post signing_complete_path(raw_token), params: { consented: "1" }
      assert signature_request.reload.completed?
      head_after_completion = signature_request.audit_chain_head_sha256
      original_verified_at = dotted_line_signers(:otp_signer).reload.auth_verified_at

      open_session do |other|
        other.get signing_signed_pdf_path(raw_token)
        other.assert_response :forbidden

        other.post signing_otp_path(raw_token)
        new_code = ActionMailer::Base.deliveries.last.text_part.body.to_s[/\b(\d{6})\b/, 1]
        other.post signing_verify_otp_path(raw_token), params: { otp_code: new_code }
        other.get signing_signed_pdf_path(raw_token)
        other.assert_response :success
      end

      assert_equal head_after_completion, signature_request.reload.audit_chain_head_sha256
      assert_equal original_verified_at, dotted_line_signers(:otp_signer).reload.auth_verified_at
    end

    test "key auth gate renders passkey input on first load, blocks until verified, and preserves audit trail on post-completion re-auth" do
      DottedLine.configure { |c| c.webauthn_origin = "https://sign.example.test" }
      pub, priv = generate_ed25519_keypair
      ec = OpenSSL::PKey::EC.generate("prime256v1")

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!

      signer = request.signers.create!(name: "Alex", email: "alex@example.com", role: "Signer", auth_mode: "key")
      SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Alex Passkey", key_type: "webauthn_es256", public_key_pem: ec.public_to_pem, credential_id: "cred-1")
      key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Alex Key", key_type: "ed25519", public_key_pem: pub)
      request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      get signing_path(raw_token)
      assert_response :success
      assert_includes response.body, "passkeySignatureInput"

      get signing_pdf_path(raw_token)
      assert_response :forbidden

      post signing_key_challenge_path(raw_token), as: :json
      assert_response :success
      payload_json = response.parsed_body.fetch("payload_json")
      sig_b64 = sign_payload_with_ed25519(priv, payload_json)

      post signing_verify_key_auth_path(raw_token), params: { signing_key_id: key.id, signature_base64: sig_b64 }
      assert_redirected_to signing_path(raw_token)

      get signing_pdf_path(raw_token)
      assert_response :success

      post signing_complete_path(raw_token), params: { consented: "1" }
      assert request.reload.completed?
      head_after_completion = request.audit_chain_head_sha256
      original_verified_at = signer.reload.auth_verified_at

      open_session do |other|
        other.get signing_signed_pdf_path(raw_token)
        other.assert_response :forbidden

        other.post signing_key_challenge_path(raw_token), as: :json
        reauth_payload = other.response.parsed_body.fetch("payload_json")
        reauth_sig = sign_payload_with_ed25519(priv, reauth_payload)
        other.post signing_verify_key_auth_path(raw_token), params: { signing_key_id: key.id, signature_base64: reauth_sig }
        other.get signing_signed_pdf_path(raw_token)
        other.assert_response :success
      end

      assert_equal head_after_completion, request.reload.audit_chain_head_sha256
      assert_equal original_verified_at, signer.reload.auth_verified_at
    end

    test "signer can decline signature request with reason" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      post signing_decline_path(raw_token), params: { reason: "Wrong company name" }
      assert_redirected_to signing_path(raw_token)
      follow_redirect!
      assert_response :success
      assert_includes response.body, "Wrong company name"
      assert signature_request.reload.declined?
    end

    test "rejects corrupt or non-PNG signature_data without blocking subsequent valid signing" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      alex = dotted_line_signers(:alex)
      signature_request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      sig_field = signature_request.fields.create!(signer: alex, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, required: true)
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      junk_png = "data:image/png;base64,#{Base64.strict_encode64("\x89PNG\r\n\x1A\njunk".b)}"
      post signing_complete_path(raw_token), params: {
        consented: "1",
        fields: { sig_field.id.to_s => { signature_data: junk_png } }
      }
      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.sent?
      assert alex.reload.notified?

      post signing_complete_path(raw_token), params: {
        consented: "1",
        fields: { sig_field.id.to_s => { signature_data: "https://example.com/not-a-png" } }
      }
      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.sent?
      assert alex.reload.notified?

      post signing_complete_path(raw_token), params: {
        consented: "1",
        fields: { sig_field.id.to_s => { signature_data: SAMPLE_PNG_DATA_URL } }
      }
      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.completed?
      assert signature_request.signed_pdf.attached?
    end

    test "rejects stale signing submission when package evidence changes after page load" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      alex = dotted_line_signers(:alex)
      signature_request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      stale_root = signature_request.current_package_merkle_root

      signature_request.evidence_artifacts.create!(
        label: "Added After Load",
        kind: "photo",
        file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "late.png", content_type: "image/png" }
      )

      post signing_complete_path(raw_token), params: {
        consented: "1",
        expected_package_merkle_root: stale_root
      }
      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.sent?
      assert_match(/evidence changed/i, flash[:alert])

      post signing_complete_path(raw_token), params: {
        consented: "1",
        expected_package_merkle_root: signature_request.current_package_merkle_root
      }
      assert_redirected_to signing_path(raw_token)
      assert signature_request.reload.completed?
    end
  end
end
