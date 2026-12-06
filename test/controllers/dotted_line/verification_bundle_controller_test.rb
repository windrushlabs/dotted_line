require "test_helper"

module DottedLine
  class VerificationBundleControllerTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
    end

    test "admin and completed signer can download checksums and detached verification bundle" do
      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: dotted_line_signers(:alex).id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      get signing_verification_bundle_path(raw_token)
      assert_response :not_found

      dotted_line_signers(:alex).complete_signing!(consented: true)

      get checksums_signature_request_path(request)
      assert_response :success
      assert_includes response.body, request.reload.signed_sha256

      get verification_bundle_signature_request_path(request)
      assert_response :success
      assert_equal "application/gzip", response.media_type

      get signing_checksums_path(raw_token)
      assert_response :success
      assert_includes response.body, request.signed_sha256

      get signing_verification_bundle_path(raw_token)
      assert_response :success
      assert_equal "application/gzip", response.media_type
    end

    test "owner-scoped saved signatures fail closed and isolate by owner" do
      get user_saved_signatures_path
      assert_response :unauthorized

      bo_sig = SavedSignature.create!(owner_email: "bo@example.com", label: "Bo Sig", kind: "signature", text_value: "Bo Li")

      DottedLine.configure do |config|
        config.authenticate_user = -> { true }
        config.current_user_email = -> { "alex@example.com" }
      end

      post user_saved_signatures_path, params: {
        saved_signature: { label: "Alex Ink", kind: "signature", signature_data: SAMPLE_PNG_DATA_URL }
      }
      assert_redirected_to user_saved_signatures_path
      alex_sig = SavedSignature.order(:id).last
      assert_equal "alex@example.com", alex_sig.owner_email

      delete user_saved_signature_path(bo_sig)
      assert_response :not_found

      delete user_saved_signature_path(alex_sig)
      assert_redirected_to user_saved_signatures_path
      refute SavedSignature.exists?(alex_sig.id)
    end

    test "saved signatures are hidden on unverified email_link pages and shown after otp verification" do
      alex = dotted_line_signers(:alex)
      SavedSignature.create!(owner_email: alex.email, label: "Alex Secret Ink", kind: "signature", text_value: "Alex")
      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      get signing_path(raw_token)
      assert_response :success
      refute_includes response.body, "Alex Secret Ink"

      otp_signer = dotted_line_signers(:otp_signer)
      SavedSignature.create!(owner_email: otp_signer.email, label: "OTP Saved Ink", kind: "signature", text_value: "OTP Signer")
      otp_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(otp_request, :original_pdf)
      otp_request.save!
      otp_request.send_out!
      otp_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      post signing_otp_path(otp_token)
      code = ActionMailer::Base.deliveries.last.text_part.body.to_s[/\b(\d{6})\b/, 1]
      post signing_verify_otp_path(otp_token), params: { otp_code: code }

      get signing_path(otp_token)
      assert_response :success
      assert_includes response.body, "OTP Saved Ink"
    end
  end
end
