require "test_helper"

module DottedLine
  class InPersonSigningsControllerTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
      DottedLine.configure { |c| c.current_admin_email = -> { "driver@windrush.example.com" } }
    end

    test "authenticated collector can collect an in-person signature with browser-format GPS and key attestation" do
      pub, priv = generate_ed25519_keypair
      collector_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Tablet Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!

      recipient = request.signers.create!(name: "Morgan Receiver", email: "morgan@example.com", role: "Recipient", auth_mode: "in_person")
      sig_field = request.fields.create!(signer: recipient, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, required: true)
      request.send_out!(actor_email: "driver@windrush.example.com")

      get in_person_signature_request_signer_path(request, recipient)
      assert_response :success
      assert_includes response.body, "In-Person Signature Collection"
      assert_includes response.body, "Step 2: GPS Location and Recipient Consent"
      assert_includes response.body, "I, Morgan Receiver, agree to sign this document electronically in person."
      refute_includes response.body, "ESIGN"
      refute_includes response.body, "Back to Request"
      refute_includes response.body, "Signing Keys"

      gps = { "status" => "denied", "reason" => "GPS turned off", "captured_at" => "2026-12-01T19:00:00.789Z" }
      field_values = { sig_field.id.to_s => { "value" => "Morgan Receiver", "signature_data" => SAMPLE_PNG_DATA_URL } }
      payload_json = build_collector_attestation_payload(recipient, field_values:, gps:, collector_email: collector_key.owner_email)
      sig_b64 = sign_payload_with_ed25519(priv, payload_json)

      post in_person_signature_request_signer_path(request, recipient), params: {
        consented: "1",
        collector_key_id: collector_key.id,
        collector_payload_json: payload_json,
        collector_signature_base64: sig_b64,
        gps:,
        fields: field_values
      }

      assert_redirected_to signature_request_path(request)
      assert request.reload.completed?
      assert_equal "denied", recipient.reload.auth_metadata.dig("gps", "status")

      get signature_request_path(request)
      assert_response :success
      assert_includes response.body, "GPS: Denied"
      assert_includes response.body, "Collector Attestation"
    end

    test "in-person collection refuses access when current_admin_email is not configured" do
      DottedLine.configure { |c| c.current_admin_email = nil }
      pub, _priv = generate_ed25519_keypair
      collector_key = SigningKey.register!(
        owner_name: "Other Staff",
        owner_email: "other@windrush.example.com",
        label: "Other Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!

      recipient = request.signers.create!(name: "Morgan Receiver", email: "morgan@example.com", role: "Recipient", auth_mode: "in_person")
      request.send_out!

      get in_person_signature_request_signer_path(request, recipient)
      assert_redirected_to signature_request_path(request)
      assert_includes flash[:alert], "current_admin_email"

      post in_person_signature_request_signer_path(request, recipient), params: { consented: "1", collector_key_id: collector_key.id }
      assert_redirected_to signature_request_path(request)
      assert request.reload.sent?
    end
  end
end
