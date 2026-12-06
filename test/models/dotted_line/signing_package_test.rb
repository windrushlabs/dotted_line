require "test_helper"

module DottedLine
  class SigningPackageTest < ActiveSupport::TestCase
    test "multi-party package allows attaching evidence before first signature, binds Merkle root into signer key signature, and freezes evidence once signed" do
      pub, priv = generate_ed25519_keypair
      alex = dotted_line_signers(:alex)
      alex_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex Key", key_type: "ed25519", public_key_pem: pub)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Certificate of Conformance")
      request.save!

      photo_bytes = DottedLineTestHelpers.build_valid_png
      report_bytes = build_sample_pdf(text: "Mill Test Report")

      photo = request.evidence_artifacts.create!(
        label: "Pallet Inspection Photo",
        kind: "photo",
        uploaded_by_email: "inspector@windrush.example.com",
        file: { io: StringIO.new(photo_bytes), filename: "pallet.png", content_type: "image/png" }
      )
      assert_equal Digest::SHA256.hexdigest(photo_bytes), photo.sha256

      refute photo.update(file: { io: StringIO.new(report_bytes), filename: "tampered.pdf", content_type: "application/pdf" })

      request.send_out!(actor_email: "qa@windrush.example.com")
      initial_merkle = request.reload.package_merkle_root
      assert initial_merkle.present?
      assert request.package_manifest_sha256.present?

      report = request.evidence_artifacts.create!(
        label: "Mill Test Report",
        kind: "inspection_report",
        file: { io: StringIO.new(report_bytes), filename: "mtr.pdf", content_type: "application/pdf" }
      )
      assert_equal Digest::SHA256.hexdigest(report_bytes), report.sha256
      updated_merkle = request.reload.package_merkle_root
      refute_equal initial_merkle, updated_merkle
      added_event = request.audit_events.find_by!(event_type: "evidence_artifact_added")
      assert_equal report.sha256, added_event.payload["sha256"]
      assert_equal updated_merkle, added_event.payload["package_merkle_root"]

      stale_payload = DottedLine::AuditEvent.canonical_json(
        signature_request_id: request.id,
        original_sha256: request.original_sha256,
        package_merkle_root: initial_merkle,
        signer_id: alex.id,
        signer_email: alex.email,
        role: alex.role,
        consented: true,
        consented_at: Time.current.utc.iso8601(6),
        fields_sha256: build_projected_fields_sha256(alex)
      )
      assert_raises(SigningError) do
        alex.complete_signing!(
          consented: true,
          signing_key: alex_key,
          key_signature_base64: sign_payload_with_ed25519(priv, stale_payload),
          key_payload_json: stale_payload
        )
      end

      sign_with_test_key!(alex, signing_key: alex_key, private_key_pem: priv)
      request.reload
      assert request.completed?
      signed_event = request.audit_events.find_by!(event_type: "signer_signed")
      assert_equal updated_merkle, signed_event.payload["package_merkle_root"]

      late_artifact = request.evidence_artifacts.build(
        label: "Late Photo",
        kind: "photo",
        file: { io: StringIO.new(photo_bytes), filename: "late.png", content_type: "image/png" }
      )
      refute late_artifact.valid?
      refute photo.update(label: "Tampered Label")
      refute photo.destroy

      manifest = JSON.parse(request.package_manifest_json)
      assert_equal 2, manifest["evidence_artifacts"].size
      assert_equal updated_merkle, manifest["merkle_root"]

      cert_text = PDF::Reader.new(StringIO.new(request.signed_pdf.download)).pages.last.text
      assert_includes cert_text, "Package Artifact Hash Manifest"
      assert_includes cert_text, "Uploaded:"
      assert_includes cert_text, photo.sha256
      assert_includes cert_text, report.sha256
      assert_includes cert_text, request.package_merkle_root
    end

    test "in-person collector can attach delivery photo after sending and bind it into collector attestation" do
      pub, priv = generate_ed25519_keypair
      collector_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Tablet Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      request = SignatureRequest.create!(title: "In-Person Proof of Delivery")
      attach_sample_pdf(request, :original_pdf, text: "Bill of Lading")
      request.save!
      recipient = request.signers.create!(name: "Morgan Receiver", email: "morgan@example.com", role: "Recipient", auth_mode: "in_person")
      request.send_out!(actor_email: "dispatch@windrush.example.com")

      photo_bytes = DottedLineTestHelpers.build_valid_png
      photo = request.evidence_artifacts.create!(
        label: "Doorstep Photo",
        kind: "photo",
        uploaded_by_email: "driver@windrush.example.com",
        file: { io: StringIO.new(photo_bytes), filename: "doorstep.png", content_type: "image/png" }
      )

      complete_in_person_with_test_key!(
        recipient,
        collector_key:,
        private_key_pem: priv,
        gps: { status: "captured", latitude: 33.448376, longitude: -112.074036, accuracy_meters: 10.0, captured_at: "2026-12-01T20:00:00.123Z" }
      )

      request.reload
      assert request.completed?
      signed_payload = JSON.parse(request.key_signatures.first.payload_json)
      assert_equal request.package_merkle_root, signed_payload["package_merkle_root"]
      assert_includes request.package_manifest_json, photo.sha256
    end

    test "collector-key-only photo package seals without external signers or base PDF and generates sealed Audit Certificate" do
      pub, priv = generate_ed25519_keypair
      driver_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Delivery Tablet Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      cert, rsa_key = generate_test_certificate_and_key
      tsa_cert, tsa_key = generate_test_certificate_and_key
      helper = self
      fake_tsa = Struct.new(:c, :k) do
        define_method(:timestamp_digest) { |hex| helper.build_rfc3161_token(sha256_hex: hex, tsa_cert: c, tsa_key: k) }
      end.new(tsa_cert, tsa_key)

      DottedLine.configure do |config|
        config.signing_certificate = cert
        config.signing_private_key = rsa_key
        config.tsa_client = fake_tsa
        config.tsa_trust_anchors = [ tsa_cert ]
      end

      package = SignatureRequest.create!(title: "Proof of Delivery — Order #4021")
      photo_bytes = DottedLineTestHelpers.build_valid_png
      photo = package.evidence_artifacts.create!(
        label: "Loading Dock Photo",
        kind: "photo",
        file: { io: StringIO.new(photo_bytes), filename: "dock.png", content_type: "image/png" }
      )

      seal_package_with_test_key!(package, collector_key: driver_key, private_key_pem: priv)

      package.reload
      assert package.completed?
      assert package.signed_pdf.attached?
      assert package.tsa_token.present?
      assert package.verify_audit_chain
      assert_equal 1, package.key_signatures.count
      assert package.key_signatures.first.verification_result.valid?
      assert_includes package.signed_pdf.download, "/adbe.pkcs7.detached".b

      cert_text = PDF::Reader.new(StringIO.new(package.signed_pdf.download)).pages.first.text
      assert_includes cert_text, "Certificate of Completion"
      assert_includes cert_text, "Collector-Key-Only Sealing"
      refute_includes cert_text, "GPS: Unavailable"
      assert_includes cert_text, photo.sha256
      assert_includes cert_text, package.package_merkle_root
      assert_includes cert_text, driver_key.fingerprint_sha256[0, 24]
    end

    test "destroying a stale already-deleted evidence artifact does not record a second removal audit event" do
      request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!(actor_email: "admin@example.com")

      artifact = request.evidence_artifacts.create!(
        label: "Temp Photo",
        kind: "photo",
        file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "temp.png", content_type: "image/png" }
      )

      first_handle = EvidenceArtifact.find(artifact.id)
      second_handle = EvidenceArtifact.find(artifact.id)

      assert first_handle.destroy
      refute second_handle.destroy
      assert_equal 1, request.audit_events.where(event_type: "evidence_artifact_removed").count
    end
  end
end
