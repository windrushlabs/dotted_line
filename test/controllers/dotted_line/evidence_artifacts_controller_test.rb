require "test_helper"

module DottedLine
  class EvidenceArtifactsControllerTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
      DottedLine.configure { |c| c.current_admin_email = -> { "driver@windrush.example.com" } }
    end

    test "admin can upload, download, and remove evidence artifacts before signing begins and download manifest after sealing" do
      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: dotted_line_signers(:alex).id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!

      photo_upload = Rack::Test::UploadedFile.new(StringIO.new(DottedLineTestHelpers.build_valid_png), "image/png", original_filename: "drop.png")
      post signature_request_evidence_artifacts_path(request), params: {
        evidence_artifact: { label: "Dropoff Photo", kind: "photo", file: photo_upload, notes: "Front gate" }
      }
      assert_redirected_to signature_request_path(request)
      artifact = request.evidence_artifacts.order(:id).last
      assert_equal "Dropoff Photo", artifact.label

      get download_signature_request_evidence_artifact_path(request, artifact)
      assert_response :success
      assert_equal "image/png", response.media_type

      request.send_out!(actor_email: "driver@windrush.example.com")
      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]

      second_upload = Rack::Test::UploadedFile.new(StringIO.new(DottedLineTestHelpers.build_valid_png), "image/png", original_filename: "dock.png")
      post signature_request_evidence_artifacts_path(request), params: {
        evidence_artifact: { label: "Dock Photo", kind: "photo", file: second_upload }
      }
      assert_redirected_to signature_request_path(request)
      assert_equal 2, request.evidence_artifacts.count
      assert_equal "driver@windrush.example.com", request.audit_events.find_by!(event_type: "evidence_artifact_added").actor_email

      temp_upload = Rack::Test::UploadedFile.new(StringIO.new(DottedLineTestHelpers.build_valid_png), "image/png", original_filename: "blurry.png")
      post signature_request_evidence_artifacts_path(request), params: {
        evidence_artifact: { label: "Blurry Photo", kind: "photo", file: temp_upload }
      }
      blurry = request.evidence_artifacts.order(:id).last
      delete signature_request_evidence_artifact_path(request, blurry)
      assert_redirected_to signature_request_path(request)
      removed_event = request.audit_events.find_by!(event_type: "evidence_artifact_removed")
      assert_equal "driver@windrush.example.com", removed_event.actor_email
      assert_equal blurry.sha256, removed_event.payload["sha256"]

      get signing_path(raw_token)
      assert_response :success
      assert_includes response.body, "Dropoff Photo"
      assert_includes response.body, "Dock Photo"

      dotted_line_signers(:alex).complete_signing!(consented: true)

      delete signature_request_evidence_artifact_path(request, artifact)
      assert_redirected_to signature_request_path(request)
      assert EvidenceArtifact.exists?(artifact.id)

      get manifest_signature_request_path(request)
      assert_response :success
      assert_equal "application/json", response.media_type
      assert_equal request.reload.package_manifest_sha256, Digest::SHA256.hexdigest(response.body)

      get signing_manifest_path(raw_token)
      assert_response :success
      assert_equal request.package_manifest_json, response.body
    end

    test "admin show page offers collector-key-only sealing for PDF-only draft packages" do
      pub, _priv = generate_ed25519_keypair
      SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Tablet Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      pdf_only_request = SignatureRequest.create!(title: "PDF-Only Collector Package")
      attach_sample_pdf(pdf_only_request, :original_pdf)
      pdf_only_request.save!

      get signature_request_path(pdf_only_request)
      assert_response :success
      assert_includes response.body, "Seal Collector-Key-Only Package"
    end
  end
end
