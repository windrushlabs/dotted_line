require "test_helper"

module DottedLine
  class SigningKeysControllerTest < ActionDispatch::IntegrationTest
    include Engine.routes.url_helpers

    setup do
      @routes = Engine.routes
      DottedLine.configure { |c| c.current_admin_email = -> { "security@windrush.example.com" } }
    end

    test "admin can register, view, rotate, and revoke signing keys" do
      pub1, _priv1 = generate_ed25519_keypair
      pub2, _priv2 = generate_ed25519_keypair

      post signing_keys_path, params: {
        signing_key: {
          owner_name: "Alexandria Montgomery-Chen",
          owner_email: "alex@example.com",
          label: "Warehouse Tablet Key",
          key_type: "ed25519",
          public_key_pem: pub1
        }
      }
      key = SigningKey.order(:id).last
      assert_redirected_to signing_key_path(key)

      get signing_keys_path
      assert_response :success
      assert_includes response.body, "Warehouse Tablet Key"

      get signing_key_path(key)
      assert_response :success
      assert_includes response.body, key.fingerprint_sha256

      post rotate_signing_key_path(key), params: {
        signing_key: {
          label: "Warehouse Tablet Key v2",
          key_type: "ed25519",
          public_key_pem: pub2
        }
      }
      rotated_key = SigningKey.order(:id).last
      assert_redirected_to signing_key_path(rotated_key)
      assert key.reload.rotated?

      post revoke_signing_key_path(rotated_key), params: {
        reason: "stolen",
        revoked_at: 1.hour.ago.utc.strftime("%Y-%m-%dT%H:%M"),
        notes: "Lost in transit"
      }
      assert_redirected_to signing_key_path(rotated_key)
      assert rotated_key.reload.revoked?
      assert_equal "stolen", rotated_key.revocation_reason
      assert_equal "security@windrush.example.com", rotated_key.revoked_by_email
    end

    test "registering a private key fails with unprocessable entity" do
      _pub, priv = generate_ed25519_keypair

      post signing_keys_path, params: {
        signing_key: {
          owner_name: "Jordan",
          owner_email: "jordan@example.com",
          label: "Bad Key",
          key_type: "ed25519",
          public_key_pem: priv
        }
      }
      assert_response :unprocessable_entity
    end

    test "invited signer can submit a line-wrapped base64 detached signature through the public signing flow" do
      pub, priv = generate_ed25519_keypair
      alex = dotted_line_signers(:alex)
      key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex Ed25519", key_type: "ed25519", public_key_pem: pub)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      get signing_path(raw_token)
      assert_response :success
      assert_includes response.body, "Alex Ed25519"

      payload_json = build_signing_payload(alex)
      wrapped_sig = "#{sign_payload_with_ed25519(priv, payload_json).scan(/.{1,32}/).join("\n")}\n"

      post signing_complete_path(raw_token), params: {
        consented: "1",
        signing_key_id: key.id,
        key_payload_json: payload_json,
        key_signature_base64: wrapped_sig
      }
      assert_redirected_to signing_path(raw_token)
      assert request.reload.completed?
      assert_equal 1, request.key_signatures.count
      assert request.key_signatures.first.verification_result.valid?
    end

    test "owner-scoped user key routes fail closed, isolate keys, and show per-document verdicts" do
      get user_signing_keys_path
      assert_response :unauthorized

      pub_alex, priv_alex = generate_ed25519_keypair
      pub_bo, _ = generate_ed25519_keypair
      bo_key = SigningKey.register!(owner_name: "Bo", owner_email: "bo@example.com", label: "Bo Key", key_type: "ed25519", public_key_pem: pub_bo)

      alex = dotted_line_signers(:alex)

      DottedLine.configure do |config|
        config.authenticate_user = -> { true }
        config.current_user_email = -> { alex.email }
        config.current_user_name = -> { alex.name }
      end

      post user_signing_keys_path, params: {
        signing_key: { label: "Alex Personal Key", key_type: "ed25519", public_key_pem: pub_alex }
      }
      alex_key = SigningKey.order(:id).last
      assert_redirected_to user_signing_key_path(alex_key)
      assert_equal alex.email, alex_key.owner_email

      req = dotted_line_signature_requests(:draft_nda)
      req.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(req, :original_pdf)
      req.save!
      req.send_out!
      sign_with_test_key!(alex, signing_key: alex_key, private_key_pem: priv_alex)

      get user_signing_key_path(bo_key)
      assert_response :not_found

      post revoke_user_signing_key_path(alex_key), params: { reason: "lost", notes: "Lost badge" }
      assert_redirected_to user_signing_key_path(alex_key)
      assert alex_key.reload.revoked?
      assert_equal alex.email, alex_key.revoked_by_email

      get user_signing_key_path(alex_key)
      assert_response :success
      assert_includes response.body, req.title
    end

    test "admin can register post-quantum keys, signer can submit hybrid dual-signature, and admin can re-seal completed archive" do
      skip "Requires OpenSSL 3.5+ post-quantum support" unless SigningKey.post_quantum_supported?

      ed_pub, ed_priv = generate_ed25519_keypair
      pq_pub, pq_priv = generate_pq_keypair("ML-DSA-65")
      archive_pub, archive_priv = generate_pq_keypair("ML-DSA-87")

      alex = dotted_line_signers(:alex)

      post signing_keys_path, params: {
        signing_key: {
          owner_name: alex.name,
          owner_email: alex.email,
          label: "Alex ML-DSA-65",
          key_type: "ml_dsa_65",
          public_key_pem: pq_pub
        }
      }
      pq_key = SigningKey.order(:id).last
      assert_redirected_to signing_key_path(pq_key)
      assert pq_key.ml_dsa_65?

      ed_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex Ed25519", key_type: "ed25519", public_key_pem: ed_pub)
      archive_key = SigningKey.register!(
        owner_name: "Security Officer",
        owner_email: "security@windrush.example.com",
        label: "Archive ML-DSA-87",
        key_type: "ml_dsa_87",
        public_key_pem: archive_pub
      )

      req = dotted_line_signature_requests(:draft_nda)
      req.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(req, :original_pdf)
      req.save!
      req.send_out!

      raw_token = ActionMailer::Base.deliveries.last.text_part.body.to_s[%r{/sign/s/([A-Za-z0-9_-]+)}, 1]
      get signing_path(raw_token)
      assert_response :success
      assert_includes response.body, "Secondary Hybrid Co-Signing Key"

      payload_json = build_signing_payload(alex)
      post signing_complete_path(raw_token), params: {
        consented: "1",
        signing_key_id: ed_key.id,
        key_payload_json: payload_json,
        key_signature_base64: sign_payload_with_raw_key(ed_priv, payload_json),
        secondary_signing_key_id: pq_key.id,
        secondary_key_signature_base64: sign_payload_with_raw_key(pq_priv, payload_json)
      }
      assert_redirected_to signing_path(raw_token)
      assert req.reload.completed?
      assert_equal 2, req.key_signatures.count
      assert_equal 1, req.key_signatures.pluck(:hybrid_group).uniq.size

      get signature_request_path(req)
      assert_response :success
      assert_includes response.body, "Archive Re-Seal"
      assert_includes response.body, "Hybrid #{req.key_signatures.first.hybrid_group[0, 8]}"

      reseal_payload = req.archive_reseal_payload(actor_email: "security@windrush.example.com")
      post reseal_archive_signature_request_path(req), params: {
        signing_key_id: archive_key.id,
        reseal_payload_json: reseal_payload,
        reseal_signature_base64: sign_payload_with_raw_key(archive_priv, reseal_payload)
      }
      assert_redirected_to signature_request_path(req)
      assert_equal 1, req.reload.key_signatures.archive_reseal.count
      assert req.key_signatures.archive_reseal.first.verification_result.valid?
    end
  end
end
