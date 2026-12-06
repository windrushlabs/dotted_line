require "test_helper"

module DottedLine
  class SigningKeyTest < ActiveSupport::TestCase
    test "registering Ed25519 and X.509 keys extracts public key, rejects private keys, preserves unknown actor, and maintains append-only hash chain" do
      pub_pem, priv_pem = generate_ed25519_keypair

      ed_key = SigningKey.register!(
        owner_name: "Alexandria Montgomery-Chen",
        owner_email: "Alex@Example.com",
        label: "Shop Floor Token",
        key_type: "ed25519",
        public_key_pem: pub_pem
      )

      assert_equal "alex@example.com", ed_key.owner_email
      assert ed_key.active?
      assert ed_key.verify_audit_chain
      assert_equal %w[ key_registered ], ed_key.key_audit_events.pluck(:event_type)
      assert_nil ed_key.key_audit_events.first.actor_email

      assert_raises(ActiveRecord::ReadOnlyRecord) { ed_key.key_audit_events.first.update!(actor_email: "tampered@example.com") }
      assert_raises(ActiveRecord::ReadOnlyRecord) { ed_key.key_audit_events.first.destroy! }

      cert, _rsa_key = generate_test_certificate_and_key
      x509_key = SigningKey.register!(
        owner_name: "Sam",
        owner_email: "sam@example.com",
        label: "CAC Smart Card",
        key_type: "x509_rsa",
        certificate_pem: cert.to_pem
      )
      assert_equal Digest::SHA256.hexdigest(cert.public_key.public_to_der), x509_key.fingerprint_sha256

      invalid_private = SigningKey.new(
        owner_name: "Bad",
        owner_email: "bad@example.com",
        label: "Leaked Key",
        key_type: "ed25519",
        public_key_pem: priv_pem
      )
      refute invalid_private.valid?
      assert_includes invalid_private.errors[:public_key_pem].join, "never a private key"
    end

    test "key-only and combined visual + key signing verify cryptographically and reject wrong owner or forged signature" do
      pub_pem, priv_pem = generate_ed25519_keypair
      other_pub, other_priv = generate_ed25519_keypair

      alex = dotted_line_signers(:alex)
      alex_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex Key", key_type: "ed25519", public_key_pem: pub_pem)
      sam_key = SigningKey.register!(owner_name: "Sam", owner_email: "sam@example.com", label: "Sam Key", key_type: "ed25519", public_key_pem: other_pub)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Key Signed Agreement")
      request.save!
      sig_field = request.fields.create!(signer: alex, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, required: true)
      request.send_out!(actor_email: "admin@example.com")

      assert_raises(SigningError) do
        sign_with_test_key!(alex, signing_key: sam_key, private_key_pem: other_priv, field_values: { sig_field.id => { signature_data: SAMPLE_PNG_DATA_URL } })
      end

      bad_payload = build_signing_payload(alex, field_values: { sig_field.id => { signature_data: SAMPLE_PNG_DATA_URL } })
      forged_sig = sign_payload_with_ed25519(other_priv, bad_payload)
      assert_raises(SigningError) do
        alex.complete_signing!(
          field_values: { sig_field.id => { signature_data: SAMPLE_PNG_DATA_URL } },
          consented: true,
          signing_key: alex_key,
          key_signature_base64: forged_sig,
          key_payload_json: bad_payload
        )
      end

      sign_with_test_key!(
        alex,
        signing_key: alex_key,
        private_key_pem: priv_pem,
        field_values: { sig_field.id => { signature_data: SAMPLE_PNG_DATA_URL } }
      )

      request.reload
      assert request.completed?
      assert_equal 1, request.key_signatures.count
      ks = request.key_signatures.first
      assert ks.verification_result.valid?
      assert_equal :valid, ks.verification_result.status
      assert_includes alex_key.reload.key_audit_events.pluck(:event_type), "key_used"

      cert_text = PDF::Reader.new(StringIO.new(request.signed_pdf.download)).pages.last.text
      assert_includes cert_text, "Cryptographic Key Signatures"
      assert_includes cert_text, alex_key.fingerprint_sha256[0, 24]
    end

    test "webauthn ES256 verifies origin, rpIdHash, UP flag, and challenge and fails closed on mismatch" do
      DottedLine.configure do |config|
        config.webauthn_origin = "https://sign.example.test"
        config.webauthn_rp_id = "sign.example.test"
      end

      ec = OpenSSL::PKey::EC.generate("prime256v1")
      alex = dotted_line_signers(:alex)
      webauthn_key = SigningKey.register!(
        owner_name: alex.name,
        owner_email: alex.email,
        label: "YubiKey Passkey",
        key_type: "webauthn_es256",
        public_key_pem: ec.public_to_pem,
        credential_id: "cred-alex-1"
      )

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Key Only Approval")
      request.save!
      request.send_out!

      payload_json = build_signing_payload(alex)
      challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(payload_json), padding: false)

      wrong_origin_client_data = JSON.generate(type: "webauthn.get", challenge:, origin: "https://evil.example.test")
      rp_auth_data = Digest::SHA256.digest("sign.example.test") + "\x05".b + [ 1 ].pack("N")
      wrong_origin_sig = ec.sign("SHA256", rp_auth_data + Digest::SHA256.digest(wrong_origin_client_data))

      assert_raises(SigningError) do
        alex.complete_signing!(
          consented: true,
          signing_key: webauthn_key,
          key_signature_base64: Base64.strict_encode64(wrong_origin_sig),
          key_payload_json: payload_json,
          authenticator_data_base64: Base64.strict_encode64(rp_auth_data),
          client_data_json: wrong_origin_client_data
        )
      end

      good_client_data = JSON.generate(type: "webauthn.get", challenge:, origin: "https://sign.example.test")
      wrong_rp_auth_data = Digest::SHA256.digest("other.example.test") + "\x05".b + [ 1 ].pack("N")
      wrong_rp_sig = ec.sign("SHA256", wrong_rp_auth_data + Digest::SHA256.digest(good_client_data))

      assert_raises(SigningError) do
        alex.complete_signing!(
          consented: true,
          signing_key: webauthn_key,
          key_signature_base64: Base64.strict_encode64(wrong_rp_sig),
          key_payload_json: payload_json,
          authenticator_data_base64: Base64.strict_encode64(wrong_rp_auth_data),
          client_data_json: good_client_data
        )
      end

      good_sig = ec.sign("SHA256", rp_auth_data + Digest::SHA256.digest(good_client_data))
      alex.complete_signing!(
        consented: true,
        signing_key: webauthn_key,
        key_signature_base64: Base64.strict_encode64(good_sig),
        key_payload_json: payload_json,
        authenticator_data_base64: Base64.strict_encode64(rp_auth_data),
        client_data_json: good_client_data
      )

      assert request.reload.completed?
      assert_equal :valid, request.key_signatures.first.verification_result.status
    end

    test "rotation retires old key for new signatures while preserving historical validity" do
      pub1, priv1 = generate_ed25519_keypair
      pub2, _priv2 = generate_ed25519_keypair
      alex = dotted_line_signers(:alex)
      key1 = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Primary Key", key_type: "ed25519", public_key_pem: pub1)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!
      sign_with_test_key!(alex, signing_key: key1, private_key_pem: priv1)

      key2 = key1.rotate!(public_key_pem: pub2, label: "Primary Key v2", actor_email: "admin@example.com")

      assert key1.reload.rotated?
      assert_equal key2, key1.replaced_by_key
      assert key1.verify_audit_chain
      assert key2.verify_audit_chain
      assert_equal :valid_historical, request.key_signatures.first.reload.verification_result.status

      second_request = SignatureRequest.create!(title: "Post-Rotation Doc")
      attach_sample_pdf(second_request, :original_pdf)
      second_signer = second_request.signers.create!(name: alex.name, email: alex.email, role: "Signer")
      second_request.send_out!

      assert_raises(SigningError) { sign_with_test_key!(second_signer, signing_key: key1, private_key_pem: priv1) }
    end

    test "revocation blocks new signatures and validates historical RFC 3161 TSA tokens at token gen_time even after TSA cert expires" do
      pub_pem, priv_pem = generate_ed25519_keypair
      alex = dotted_line_signers(:alex)
      key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Field Key", key_type: "ed25519", public_key_pem: pub_pem)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      signed_time = 2.hours.ago.utc.floor(6)
      expired_tsa_cert, expired_tsa_key = generate_test_certificate_and_key(not_before: 4.hours.ago, not_after: 30.minutes.ago)
      untrusted_cert, _untrusted_key = generate_test_certificate_and_key
      helper = self
      fake_tsa = Struct.new(:gen_time, :cert, :priv) do
        define_method(:timestamp_digest) { |hex| helper.build_rfc3161_token(sha256_hex: hex, gen_time:, tsa_cert: cert, tsa_key: priv) }
      end.new(signed_time, expired_tsa_cert, expired_tsa_key)

      DottedLine.configure do |c|
        c.tsa_client = fake_tsa
        c.tsa_trust_anchors = [ expired_tsa_cert ]
      end

      sign_with_test_key!(alex, signing_key: key, private_key_pem: priv_pem)
      ks = request.key_signatures.first
      ks.update!(signed_at: signed_time)

      key.revoke!(reason: "stolen", revoked_at: 1.hour.ago, notes: "Tablet stolen from truck", actor_email: "security@example.com")
      assert key.reload.revoked?
      assert key.verify_audit_chain

      verdict_before = ks.reload.verification_result
      assert verdict_before.valid?
      assert_equal :valid_before_revocation, verdict_before.status

      predated_token = build_rfc3161_token(sha256_hex: ks.signature_sha256, gen_time: 5.hours.ago.utc, tsa_cert: expired_tsa_cert, tsa_key: expired_tsa_key)
      assert_nil TsaClient.extract_timestamp(predated_token, expected_sha256: ks.signature_sha256)

      DottedLine.configure { |c| c.tsa_trust_anchors = [ untrusted_cert ] }
      verdict_untrusted = ks.reload.verification_result
      refute verdict_untrusted.valid?
      assert_equal :compromised_window_uncorroborated, verdict_untrusted.status

      active_tsa_cert, active_tsa_key = generate_test_certificate_and_key
      DottedLine.configure { |c| c.tsa_trust_anchors = [ active_tsa_cert ] }
      late_token = build_rfc3161_token(sha256_hex: ks.signature_sha256, gen_time: 30.minutes.ago.utc, tsa_cert: active_tsa_cert, tsa_key: active_tsa_key)
      ks.update!(tsa_token: late_token)
      verdict_late = ks.reload.verification_result
      refute verdict_late.valid?
      assert_equal :compromised_window_uncorroborated, verdict_late.status

      key.update!(revoked_at: 3.hours.ago.utc)
      verdict_after = ks.reload.verification_result
      refute verdict_after.valid?
      assert_equal :revoked_at_signing_time, verdict_after.status

      new_request = SignatureRequest.create!(title: "Blocked After Revocation")
      attach_sample_pdf(new_request, :original_pdf)
      new_signer = new_request.signers.create!(name: alex.name, email: alex.email, role: "Signer")
      new_request.send_out!

      assert_raises(SigningError) { sign_with_test_key!(new_signer, signing_key: key, private_key_pem: priv_pem) }
    end

    test "TSA failure before lock leaves sequential signing request unstranded and retryable" do
      pub_pem, priv_pem = generate_ed25519_keypair
      alex = dotted_line_signers(:alex)
      bo = dotted_line_signers(:bo)
      key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Retryable Key", key_type: "ed25519", public_key_pem: pub_pem)

      request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      failing_tsa = mock("failing_tsa")
      failing_tsa.expects(:timestamp_digest).raises(TsaError, "TSA timeout")
      DottedLine.configure { |c| c.tsa_client = failing_tsa }

      assert_raises(TsaError) { sign_with_test_key!(alex, signing_key: key, private_key_pem: priv_pem) }

      assert alex.reload.notified?
      assert alex.can_sign?
      assert bo.reload.pending?
      assert_equal 0, request.key_signatures.count
    end

    test "rejects RSA signing keys smaller than 2048 bits" do
      weak_rsa = OpenSSL::PKey::RSA.generate(1024)
      key = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Weak RSA",
        key_type: "x509_rsa",
        public_key_pem: weak_rsa.public_to_pem
      )
      refute key.valid?
      assert_includes key.errors[:public_key_pem].join(" "), "2048"
    end
  end
end
