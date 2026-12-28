require "test_helper"

module DottedLine
  class AdminFlowTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
    end

    test "admin routes fail closed when authenticate_admin is nil or returns false" do
      DottedLine.configure { |c| c.authenticate_admin = nil }
      get signature_requests_path
      assert_response :unauthorized

      DottedLine.configure { |c| c.authenticate_admin = -> { false } }
      get templates_path
      assert_response :unauthorized

      DottedLine.configure { |c| c.authenticate_admin = -> { nil } }
      get signature_requests_path
      assert_response :unauthorized

      DottedLine.configure { |c| c.authenticate_admin = -> { redirect_to "/login" } }
      get signature_requests_path
      assert_redirected_to "/login"
    end

    test "sending records the configured admin email as the actor" do
      DottedLine.configure { |c| c.current_admin_email = -> { "operations@windrush.example.com" } }
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!

      post send_out_signature_request_path(signature_request)

      assert_equal "operations@windrush.example.com", signature_request.audit_events.find_by!(event_type: "signature_request_sent").actor_email
    end

    test "template crud, field placement json api, and creating signature request from template" do
      pdf_file = Rack::Test::UploadedFile.new(StringIO.new(build_sample_pdf(text: "Template PDF")), "application/pdf", original_filename: "template.pdf")

      post templates_path, params: { template: { title: "Standard NDA", description: "Mutual", pdf: pdf_file } }
      template = Template.order(:id).last
      assert_redirected_to template_path(template)

      get pdf_template_path(template)
      assert_response :success
      assert_equal "application/pdf", response.media_type

      post template_fields_path(template), params: {
        field: { field_type: "signature", role: "Client", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, required: true }
      }, as: :json
      assert_response :created
      field_id = response.parsed_body.fetch("id")

      patch template_field_path(template, field_id), params: { field: { x: 0.2, y: 0.65, label: "Client Signature" } }, as: :json
      assert_response :success
      assert_in_delta 0.2, response.parsed_body.fetch("x"), 0.001

      DottedLine.configure { |c| c.sms_adapter = ->(phone_number:, code:, signer:) { { delivery_id: "SM1" } } }

      post create_signature_request_template_path(template), params: {
        title: "Acme NDA",
        signers: [ { name: "Alex", email: "alex@example.com", role: "Client", signing_order: 1, auth_mode: "sms_otp", phone_number: "+15551234567" } ]
      }
      signature_request = SignatureRequest.order(:id).last
      assert_redirected_to signature_request_path(signature_request)
      assert_equal 1, signature_request.fields.count
      assert_equal "alex@example.com", signature_request.fields.first.signer.email
      assert_equal "sms_otp", signature_request.signers.first.auth_mode
      assert_equal "+15551234567", signature_request.signers.first.phone_number

      delete template_field_path(template, field_id), as: :json
      assert_response :no_content
    end

    test "signature request builder adds signers, places fields, sends request, and never exposes raw signing token in admin UI" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!

      signer = dotted_line_signers(:alex)
      no_fields_notice = "[data-dl-fieldless-signer-id='#{signer.id}']:not(.dl-hidden)"
      get signature_request_path(signature_request)
      assert_select no_fields_notice

      post signature_request_fields_path(signature_request), params: {
        field: { field_type: "signature", signer_id: signer.id, page: 1, x: 0.12, y: 0.72, width: 0.26, height: 0.06, required: true }
      }, as: :json
      assert_response :created
      get signature_request_path(signature_request)
      assert_select no_fields_notice, count: 0

      post send_out_signature_request_path(signature_request)
      assert_redirected_to signature_request_path(signature_request)

      mail = ActionMailer::Base.deliveries.last
      raw_token = mail.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      assert raw_token.present?

      get signature_request_path(signature_request)
      assert_response :success
      refute_includes response.body, raw_token
      assert_includes response.body, signature_request.reload.original_sha256
    end

    test "voiding a sent request makes its signing link and PDF unavailable" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      get signing_pdf_path(raw_token)
      assert_response :success

      post void_signature_request_path(signature_request)

      assert_redirected_to signature_request_path(signature_request)
      get signing_path(raw_token)
      assert_response :not_found
      get signing_pdf_path(raw_token)
      assert_response :not_found

      get signature_request_path(signature_request)
      assert_response :success
      assert_select "form[action=?]", void_signature_request_path(signature_request), count: 0
    end

    test "deleting a draft signature request created in the admin ui removes it" do
      pdf_file = Rack::Test::UploadedFile.new(StringIO.new(build_sample_pdf), "application/pdf", original_filename: "draft.pdf")
      post signature_requests_path, params: { signature_request: { title: "Throwaway Draft", original_pdf: pdf_file } }
      signature_request = SignatureRequest.order(:id).last

      delete signature_request_path(signature_request)

      assert_redirected_to signature_requests_path
      refute SignatureRequest.exists?(signature_request.id)
    end

    test "resending an invitation emails the notified signer a new link" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.send_out!
      ActionMailer::Base.deliveries.clear
      signer = dotted_line_signers(:alex)

      post resend_invitation_signature_request_signer_path(signature_request, signer)

      assert_redirected_to signature_request_path(signature_request)
      assert_equal [ signer.email ], ActionMailer::Base.deliveries.map(&:to).flatten
    end

    test "collector-key-only sealing works with detached keys, warns for passkey-only collectors, and refuses when current_admin_email is unset" do
      DottedLine.configure { |c| c.current_admin_email = -> { "driver@windrush.example.com" } }
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Tablet Passkey",
        key_type: "webauthn_es256",
        public_key_pem: ec.public_to_pem,
        credential_id: "cred-driver-1"
      )

      package = SignatureRequest.create!(title: "Delivery Package #99")
      package.evidence_artifacts.create!(
        label: "Dropoff Photo",
        kind: "photo",
        file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "drop.png", content_type: "image/png" }
      )

      get signature_request_path(package)
      assert_response :success
      assert_includes response.body, "Your active keys are passkeys only"

      pub, priv = generate_ed25519_keypair
      driver_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Delivery Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      get signature_request_path(package)
      assert_response :success
      assert_includes response.body, "Seal Collector-Key-Only Package"

      payload_json = package.collector_package_payload(collector_email: driver_key.owner_email)
      wrapped_sig = "#{sign_payload_with_ed25519(priv, payload_json).scan(/.{1,32}/).join("\n")}\n"

      post seal_with_collector_key_signature_request_path(package), params: {
        collector_key_id: driver_key.id,
        collector_payload_json: payload_json,
        collector_signature_base64: wrapped_sig
      }
      assert_redirected_to signature_request_path(package)
      assert package.reload.completed?

      DottedLine.configure { |c| c.current_admin_email = nil }
      second_package = SignatureRequest.create!(title: "Unscoped Package")
      second_package.evidence_artifacts.create!(
        label: "Photo",
        kind: "photo",
        file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "p.png", content_type: "image/png" }
      )

      post seal_with_collector_key_signature_request_path(second_package), params: { collector_key_id: driver_key.id }
      assert_redirected_to signature_request_path(second_package)
      assert second_package.reload.draft?
    end
  end
end
