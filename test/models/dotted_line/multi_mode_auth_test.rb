require "test_helper"

module DottedLine
  class MultiModeAuthTest < ActiveSupport::TestCase
    test "sms_otp requires E.164 phone number, delivers via pluggable sms_adapter, logs external delivery id, and verifies OTP" do
      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf, text: "SMS Verified Agreement")
      request.save!

      no_adapter_signer = request.signers.build(name: "Taylor", email: "taylor@example.com", role: "Signer", auth_mode: "sms_otp", phone_number: "+15551234567")
      refute no_adapter_signer.valid?

      sent_codes = []
      DottedLine.configure do |config|
        config.sms_adapter = ->(phone_number:, code:, signer:) do
          sent_codes << [ phone_number, code, signer.id ]
          { delivery_id: "SM1234567890", provider: "twilio" }
        end
      end

      invalid_signer = request.signers.build(name: "Taylor", email: "taylor@example.com", role: "Signer", auth_mode: "sms_otp", phone_number: "555-1234")
      refute invalid_signer.valid?

      signer = request.signers.create!(name: "Taylor", email: "taylor@example.com", role: "Signer", auth_mode: "sms_otp", phone_number: "+15551234567")
      request.send_out!(actor_email: "admin@example.com")

      DottedLine.configure { |config| config.sms_adapter = nil }
      assert_raises(ConfigurationError) { signer.deliver_otp! }

      DottedLine.configure do |config|
        config.sms_adapter = ->(phone_number:, code:, signer:) do
          sent_codes << [ phone_number, code, signer.id ]
          { delivery_id: "SM1234567890", provider: "twilio" }
        end
      end

      delivery = signer.deliver_otp!(ip_address: "198.51.100.1")
      assert_equal "SM1234567890", delivery["delivery_id"]
      assert_equal 1, sent_codes.size
      assert_equal "+15551234567", sent_codes.first[0]
      raw_code = sent_codes.first[1]

      assert_raises(SigningError) { signer.complete_signing!(consented: true) }
      refute signer.verify_otp!("000000")

      DottedLine.configure { |config| config.sms_adapter = nil }
      assert signer.verify_otp!(raw_code, ip_address: "198.51.100.1")

      assert signer.reload.auth_verified_at.present?
      assert_equal "SM1234567890", signer.auth_metadata.dig("sms_delivery", "delivery_id")
      refute_includes signer.auth_metadata.to_json, raw_code

      signer.complete_signing!(consented: true, ip_address: "198.51.100.1")
      assert request.reload.completed?

      cert_text = PDF::Reader.new(StringIO.new(request.signed_pdf.download)).pages.last.text
      assert_includes cert_text, "SM1234567890"
      assert_includes cert_text, "Sms Otp"
    end

    test "key auth mode enforces single-use challenge verification with an active owned key before signing" do
      pub, priv = generate_ed25519_keypair
      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Key Authenticated Contract")
      request.save!

      signer = request.signers.create!(name: "Alex", email: "alex@example.com", role: "Signer", auth_mode: "key")
      key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Alex Key", key_type: "ed25519", public_key_pem: pub)
      request.send_out!

      assert_raises(SigningError) { signer.complete_signing!(consented: true) }

      challenge_json = signer.issue_key_auth_challenge!
      sig_b64 = sign_payload_with_ed25519(priv, challenge_json)

      signer.verify_key_auth_assertion!(signing_key: key, signature_base64: sig_b64, ip_address: "198.51.100.2")
      assert signer.reload.auth_verified_at.present?
      assert_nil signer.auth_challenge_nonce
      assert_equal key.fingerprint_sha256, signer.auth_metadata["signing_key_fingerprint_sha256"]

      assert_raises(SigningError) { signer.verify_key_auth_assertion!(signing_key: key, signature_base64: sig_b64) }

      signer.complete_signing!(consented: true, ip_address: "198.51.100.2")
      assert request.reload.completed?
      assert_includes request.audit_events.pluck(:event_type), "key_auth_verified"
    end

    test "in-person collection skips email invite, records GPS and collector key attestation, and rejects revoked collector key" do
      pub, priv = generate_ed25519_keypair
      collector_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Delivery Tablet Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Proof of Delivery")
      request.save!

      recipient = request.signers.create!(name: "Morgan Receiver", email: "morgan@customer.example.com", role: "Recipient", auth_mode: "in_person")
      sig_field = request.fields.create!(signer: recipient, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, required: true)

      ActionMailer::Base.deliveries.clear
      request.send_out!(actor_email: "dispatch@windrush.example.com")
      assert_equal 0, ActionMailer::Base.deliveries.size
      assert_nil recipient.reload.token_digest
      assert recipient.notified?

      assert_raises(SigningError) { recipient.complete_signing!(consented: true) }

      gps = { status: "captured", latitude: 33.448376, longitude: -112.074036, accuracy_meters: 12.5, captured_at: "2026-12-01T18:30:00.456Z" }
      complete_in_person_with_test_key!(
        recipient,
        collector_key:,
        private_key_pem: priv,
        field_values: { sig_field.id => { value: "Morgan Receiver", signature_data: SAMPLE_PNG_DATA_URL } },
        gps:,
        ip_address: "198.51.100.9"
      )

      assert request.reload.completed?
      assert recipient.reload.signed?
      assert_equal "captured", recipient.auth_metadata.dig("gps", "status")
      assert_in_delta 33.448376, recipient.auth_metadata.dig("gps", "latitude"), 0.000001
      assert_equal "collector_attestation", request.key_signatures.first.role
      assert request.key_signatures.first.verification_result.valid?
      assert_includes request.audit_events.pluck(:event_type), "in_person_collected"

      cert_text = PDF::Reader.new(StringIO.new(request.signed_pdf.download)).pages.last.text
      assert_includes cert_text, "Casey Driver"
      assert_includes cert_text, "Collector Attestation"
      assert_includes cert_text, "33.448376"
      assert_includes cert_text, "-112.074036"

      collector_key.revoke!(reason: "stolen", actor_email: "security@windrush.example.com")
      second_req = SignatureRequest.create!(title: "Second Delivery")
      attach_sample_pdf(second_req, :original_pdf)
      second_recipient = second_req.signers.create!(name: "Pat", email: "pat@example.com", role: "Recipient", auth_mode: "in_person")
      second_req.send_out!

      assert_raises(SigningError) do
        complete_in_person_with_test_key!(
          second_recipient,
          collector_key:,
          private_key_pem: priv,
          gps: { status: "denied", reason: "Location permission denied" }
        )
      end
    end

    test "re-authenticating after signing while another signer is pending does not overwrite certificate metadata" do
      pub1, priv1 = generate_ed25519_keypair
      pub2, priv2 = generate_ed25519_keypair
      desk_key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Desk Key", key_type: "ed25519", public_key_pem: pub1)
      phone_key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Phone Key", key_type: "ed25519", public_key_pem: pub2)

      delivery_counter = 0
      DottedLine.configure do |config|
        config.sms_adapter = ->(phone_number:, code:, signer:) do
          delivery_counter += 1
          { delivery_id: "SM-DELIVERY-#{delivery_counter}", provider: "twilio" }
        end
      end

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Multi-Signer Contract")
      request.save!

      first_signer = request.signers.create!(name: "Alex", email: "alex@example.com", role: "First", signing_order: 1, auth_mode: "key")
      second_signer = request.signers.create!(name: "Taylor", email: "taylor@example.com", role: "Second", signing_order: 2, auth_mode: "sms_otp", phone_number: "+15551234567")
      third_signer = request.signers.create!(name: "Jordan", email: "jordan@example.com", role: "Third", signing_order: 3, auth_mode: "email_link")
      request.send_out!

      c1 = first_signer.issue_key_auth_challenge!
      first_signer.verify_key_auth_assertion!(signing_key: desk_key, signature_base64: sign_payload_with_ed25519(priv1, c1))
      first_signer.complete_signing!(consented: true)

      c2 = first_signer.issue_key_auth_challenge!
      first_signer.verify_key_auth_assertion!(signing_key: phone_key, signature_base64: sign_payload_with_ed25519(priv2, c2))
      assert_equal desk_key.fingerprint_sha256, first_signer.reload.auth_metadata["signing_key_fingerprint_sha256"]

      last_sms_code = nil
      DottedLine.configure do |config|
        config.sms_adapter = ->(phone_number:, code:, signer:) do
          delivery_counter += 1
          last_sms_code = code
          { delivery_id: "SM-DELIVERY-#{delivery_counter}", provider: "twilio" }
        end
      end

      second_signer.deliver_otp!
      assert second_signer.verify_otp!(last_sms_code)
      second_signer.complete_signing!(consented: true)
      original_delivery_id = second_signer.reload.auth_metadata.dig("sms_delivery", "delivery_id")

      second_signer.deliver_otp!
      assert second_signer.verify_otp!(last_sms_code)
      assert_equal original_delivery_id, second_signer.reload.auth_metadata.dig("sms_delivery", "delivery_id")

      third_signer.complete_signing!(consented: true)
      cert_text = PDF::Reader.new(StringIO.new(request.reload.signed_pdf.download)).pages.last.text
      assert_includes cert_text, desk_key.fingerprint_sha256[0, 24]
      refute_includes cert_text, phone_key.fingerprint_sha256[0, 24]
      assert_includes cert_text, original_delivery_id
    end
  end
end
