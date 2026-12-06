require "test_helper"

module DottedLine
  class PostQuantumSigningTest < ActiveSupport::TestCase
    test "registers and verifies ML-DSA-44, ML-DSA-65, ML-DSA-87, and SLH-DSA keys and rejects mismatched key types or private keys" do
      skip "Requires OpenSSL 3.5+ post-quantum support" unless SigningKey.post_quantum_supported?

      ml44_pub, ml44_priv = generate_pq_keypair("ML-DSA-44")
      ml65_pub, ml65_priv = generate_pq_keypair("ML-DSA-65")
      ml87_pub, ml87_priv = generate_pq_keypair("ML-DSA-87")
      slh_pub, slh_priv = generate_pq_keypair("SLH-DSA-SHA2-128s")

      keys = [
        [ "ml_dsa_44", ml44_pub, ml44_priv, "ml_dsa_44" ],
        [ "ml_dsa_65", ml65_pub, ml65_priv, "ml_dsa_65" ],
        [ "ml_dsa_87", ml87_pub, ml87_priv, "ml_dsa_87" ],
        [ "slh_dsa", slh_pub, slh_priv, "slh_dsa_sha2_128s" ]
      ]

      payload = '{"hello":"post-quantum"}'

      keys.each do |key_type, pub_pem, priv_pem, expected_algorithm|
        key = SigningKey.register!(
          owner_name: "Alex",
          owner_email: "alex@example.com",
          label: "PQ #{key_type}",
          key_type:,
          public_key_pem: pub_pem
        )

        assert key.post_quantum?
        refute key.classical?
        assert_equal expected_algorithm, key.algorithm_name
        assert key.verify_audit_chain

        sig_bytes = Base64.strict_decode64(sign_payload_with_raw_key(priv_pem, payload))
        assert key.verify_signature(payload, sig_bytes)
        refute key.verify_signature("#{payload}!", sig_bytes)
      end

      mismatched_pq = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Wrong ML-DSA",
        key_type: "ml_dsa_44",
        public_key_pem: ml65_pub
      )
      refute mismatched_pq.valid?
      assert_includes mismatched_pq.errors[:public_key_pem].join(" "), "ML-DSA-44"

      mismatched_ed = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "PQ Under Ed25519",
        key_type: "ed25519",
        public_key_pem: ml65_pub
      )
      refute mismatched_ed.valid?
      assert_includes mismatched_ed.errors[:public_key_pem].join(" "), "Ed25519"

      private_pq = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Leaked PQ",
        key_type: "ml_dsa_65",
        public_key_pem: ml65_priv
      )
      refute private_pq.valid?
      assert_includes private_pq.errors[:public_key_pem].join(" "), "never a private key"
    end

    test "degrades gracefully when host OpenSSL lacks post-quantum support" do
      pub_pem = if SigningKey.post_quantum_supported?
        generate_pq_keypair("ML-DSA-65").first
      else
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA0000000000000000000000000000000000000000000=\n-----END PUBLIC KEY-----\n"
      end

      SigningKey.stubs(:post_quantum_supported?).returns(false)
      refute SigningKey.algorithm_supported?("ml_dsa_65")
      assert SigningKey.algorithm_supported?("ed25519")

      rejected = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Unsupported ML-DSA",
        key_type: "ml_dsa_65",
        public_key_pem: pub_pem
      )
      refute rejected.valid?
      assert_includes rejected.errors[:key_type].join(" "), "OpenSSL 3.5+"
      assert_empty rejected.errors[:fingerprint_sha256]

      ed_pub, _ed_priv = generate_ed25519_keypair
      ed_key = SigningKey.register!(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Classical Still Works",
        key_type: "ed25519",
        public_key_pem: ed_pub
      )
      assert ed_key.persisted?

      stored_pq = SigningKey.new(
        owner_name: "Alex",
        owner_email: "alex@example.com",
        label: "Existing PQ Key",
        key_type: "ml_dsa_65",
        public_key_pem: pub_pem,
        fingerprint_sha256: Digest::SHA256.hexdigest("stored-pq-key")
      )
      stored_pq.save!(validate: false)

      assert_raises(SigningError, match: /OpenSSL 3\.5\+/) do
        KeySignature.prepare!(
          signing_key: stored_pq,
          expected_owner_email: "alex@example.com",
          signature_base64: Base64.strict_encode64("sig"),
          payload_json: '{"test":true}'
        )
      end

      req = dotted_line_signature_requests(:draft_nda)
      payload_json = '{"stored":"pq"}'
      sig_bytes = "opaque-pq-signature"
      ks = KeySignature.create!(
        signature_request: req,
        signing_key: stored_pq,
        role: "signer",
        algorithm: "ml_dsa_65",
        payload_json:,
        payload_sha256: Digest::SHA256.hexdigest(payload_json),
        signature_base64: Base64.strict_encode64(sig_bytes),
        signature_sha256: Digest::SHA256.hexdigest(sig_bytes),
        signed_at: Time.current.utc
      )

      verdict = ks.verification_result
      assert_equal :unsupported_algorithm, verdict.status
      refute verdict.valid?
      assert_includes verdict.message, "OpenSSL 3.5+"

      stored_pq.revoke!(reason: "stolen", actor_email: "alex@example.com")
      assert stored_pq.reload.revoked?
    end

    test "rejects non-hybrid pairs when two classical keys are submitted together" do
      pub1, priv1 = generate_ed25519_keypair
      pub2, priv2 = generate_ed25519_keypair

      alex = dotted_line_signers(:alex)
      key1 = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Ed1", key_type: "ed25519", public_key_pem: pub1)
      key2 = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Ed2", key_type: "ed25519", public_key_pem: pub2)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf)
      request.save!
      request.send_out!

      payload_json = build_signing_payload(alex)
      assert_raises(SigningError, match: /one classical key and one post-quantum key/) do
        alex.complete_signing!(
          consented: true,
          signing_key: key1,
          key_signature_base64: sign_payload_with_raw_key(priv1, payload_json),
          key_payload_json: payload_json,
          secondary_signing_key: key2,
          secondary_key_signature_base64: sign_payload_with_raw_key(priv2, payload_json)
        )
      end
    end

    test "hybrid dual-signing binds classical and post-quantum keys over the same payload across signer, programmatic, and collector sealing flows" do
      skip "Requires OpenSSL 3.5+ post-quantum support" unless SigningKey.post_quantum_supported?

      ed_pub, ed_priv = generate_ed25519_keypair
      pq_pub, pq_priv = generate_pq_keypair("ML-DSA-65")
      slh_pub, slh_priv = generate_pq_keypair("SLH-DSA-SHA2-128s")

      alex = dotted_line_signers(:alex)
      ed_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex Ed25519", key_type: "ed25519", public_key_pem: ed_pub)
      pq_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex ML-DSA-65", key_type: "ml_dsa_65", public_key_pem: pq_pub)
      slh_key = SigningKey.register!(owner_name: alex.name, owner_email: alex.email, label: "Alex SLH-DSA", key_type: "slh_dsa", public_key_pem: slh_pub)

      request = dotted_line_signature_requests(:draft_nda)
      request.signers.where.not(id: alex.id).destroy_all
      attach_sample_pdf(request, :original_pdf, text: "Hybrid Dual-Signed Agreement")
      request.save!
      request.send_out!

      payload_json = build_signing_payload(alex)

      assert_raises(SigningError, match: /one classical key and one post-quantum key/) do
        alex.complete_signing!(
          consented: true,
          signing_key: pq_key,
          key_signature_base64: sign_payload_with_raw_key(pq_priv, payload_json),
          key_payload_json: payload_json,
          secondary_signing_key: slh_key,
          secondary_key_signature_base64: sign_payload_with_raw_key(slh_priv, payload_json)
        )
      end

      alex.complete_signing!(
        consented: true,
        signing_key: ed_key,
        key_signature_base64: sign_payload_with_raw_key(ed_priv, payload_json),
        key_payload_json: payload_json,
        secondary_signing_key: pq_key,
        secondary_key_signature_base64: sign_payload_with_raw_key(pq_priv, payload_json)
      )

      request.reload
      assert request.completed?
      assert_equal 2, request.key_signatures.count
      ks1, ks2 = request.key_signatures.order(:id).to_a
      assert ks1.hybrid_group.present?
      assert_equal ks1.hybrid_group, ks2.hybrid_group
      assert_equal ks1.payload_sha256, ks2.payload_sha256
      assert_equal %w[ ed25519 ml_dsa_65 ], [ ks1.algorithm, ks2.algorithm ]
      assert ks1.verification_result.valid?
      assert ks2.verification_result.valid?

      manifest = JSON.parse(request.package_manifest_json)
      assert_equal [ ks1.hybrid_group, ks1.hybrid_group ], manifest["key_signatures"].map { |entry| entry["hybrid_group"] }

      cert_text = PDF::Reader.new(StringIO.new(request.signed_pdf.download)).pages.last.text
      assert_includes cert_text, "Hybrid: #{ks1.hybrid_group[0, 8]}"

      prog_request = SignatureRequest.sign_programmatically!(
        pdf: build_sample_pdf(text: "Programmatic Hybrid"),
        title: "Programmatic Hybrid",
        signer_name: alex.name,
        signer_email: alex.email,
        signing_key: ed_key,
        private_key: ed_priv,
        secondary_signing_key: pq_key,
        secondary_private_key: pq_priv
      )
      assert prog_request.completed?
      assert_equal 2, prog_request.key_signatures.count
      assert_equal 1, prog_request.key_signatures.pluck(:hybrid_group).uniq.size
      assert prog_request.key_signatures.all? { |ks| ks.verification_result.valid? }

      sealed_package = SignatureRequest.seal_package!(
        title: "Hybrid Collector Package",
        collector_key: ed_key,
        private_key: ed_priv,
        secondary_collector_key: slh_key,
        secondary_private_key: slh_priv,
        evidence: [
          { label: "Photo", kind: "photo", file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "photo.png", content_type: "image/png" } }
        ]
      )
      assert sealed_package.completed?
      assert_equal 2, sealed_package.key_signatures.count
      assert_equal %w[ ed25519 slh_dsa_sha2_128s ], sealed_package.key_signatures.order(:id).pluck(:algorithm)
      assert_equal 1, sealed_package.key_signatures.pluck(:hybrid_group).uniq.size
      assert sealed_package.key_signatures.all? { |ks| ks.verification_result.valid? }
    end

    test "reseal_archive! chains multi-generation attestations with fresh TSA tokens while keeping manifest immutable" do
      ed_pub, ed_priv = generate_ed25519_keypair
      archiver_pub, archiver_priv = generate_ed25519_keypair

      signer_key = SigningKey.register!(owner_name: "Alex", owner_email: "alex@example.com", label: "Original Ed25519", key_type: "ed25519", public_key_pem: ed_pub)
      archiver_key = SigningKey.register!(owner_name: "Archiver", owner_email: "archive@example.com", label: "Archive Ed25519", key_type: "ed25519", public_key_pem: archiver_pub)

      draft = dotted_line_signature_requests(:draft_nda)
      assert_raises(SigningError, match: /Only completed/) do
        draft.reseal_archive!(signing_key: archiver_key, private_key: archiver_priv, actor_email: "archive@example.com")
      end

      tsa_cert, tsa_key = generate_test_certificate_and_key
      tsa_time_1 = 10.minutes.ago.utc.floor(6)
      tsa_time_2 = 1.minute.ago.utc.floor(6)
      current_tsa_time = tsa_time_1
      helper = self
      fake_tsa = Object.new
      fake_tsa.define_singleton_method(:timestamp_digest) do |hex|
        helper.build_rfc3161_token(sha256_hex: hex, gen_time: current_tsa_time, tsa_cert:, tsa_key:)
      end
      DottedLine.configure do |config|
        config.tsa_client = fake_tsa
        config.tsa_trust_anchors = [ tsa_cert ]
      end

      request = SignatureRequest.sign_programmatically!(
        pdf: build_sample_pdf(text: "20 Year Retention Contract"),
        title: "Long-Term Archive Contract",
        signer_name: "Alex",
        signer_email: "alex@example.com",
        signing_key: signer_key,
        private_key: ed_priv
      )

      original_manifest_sha = request.package_manifest_sha256
      original_signed_sha = request.signed_sha256
      audit_head_before_reseal = request.audit_chain_head_sha256
      stale_payload = request.archive_reseal_payload(actor_email: "archive@example.com")

      notifications = []
      subscriber = ActiveSupport::Notifications.subscribe("dotted_line.signature_request.archive_resealed") do |*args|
        notifications << ActiveSupport::Notifications::Event.new(*args).payload
      end

      current_tsa_time = tsa_time_2
      if SigningKey.post_quantum_supported?
        pq_pub, pq_priv = generate_pq_keypair("ML-DSA-87")
        pq_archiver_key = SigningKey.register!(owner_name: "Archiver", owner_email: "archive@example.com", label: "Archive ML-DSA-87", key_type: "ml_dsa_87", public_key_pem: pq_pub)

        request.reseal_archive!(
          signing_key: archiver_key,
          private_key: archiver_priv,
          secondary_signing_key: pq_archiver_key,
          secondary_private_key: pq_priv,
          actor_email: "archive@example.com"
        )
        expected_reseal_count = 2
      else
        request.reseal_archive!(
          signing_key: archiver_key,
          private_key: archiver_priv,
          actor_email: "archive@example.com"
        )
        expected_reseal_count = 1
      end

      request.reload
      assert_equal original_manifest_sha, request.package_manifest_sha256
      assert_equal original_signed_sha, request.signed_sha256
      refute_equal audit_head_before_reseal, request.audit_chain_head_sha256
      assert request.verify_audit_chain

      reseal_sigs = request.key_signatures.archive_reseal.order(:id).to_a
      assert_equal expected_reseal_count, reseal_sigs.size
      reseal_sigs.each do |ks|
        assert ks.verification_result.valid?
        assert_equal tsa_time_2.to_i, ks.corroborated_tsa_timestamp.to_i
        parsed = JSON.parse(ks.payload_json)
        assert_equal "archive_reseal", parsed["purpose"]
        assert_equal original_manifest_sha, parsed["package_manifest_sha256"]
        assert_equal audit_head_before_reseal, parsed["audit_chain_head_sha256"]
        assert_nil parsed["previous_reseal_signature_sha256"]
        assert_equal 1, parsed["reseal_sequence"]
      end

      assert_equal 1, notifications.size
      assert_equal 1, notifications.first[:reseal_sequence]

      assert_raises(SigningError, match: /does not match current completed package state/) do
        request.reseal_archive!(
          signing_key: archiver_key,
          payload_json: stale_payload,
          signature_base64: sign_payload_with_raw_key(archiver_priv, stale_payload),
          actor_email: "archive@example.com"
        )
      end

      second_payload = request.archive_reseal_payload(actor_email: "archive@example.com")
      request.reseal_archive!(
        signing_key: archiver_key,
        payload_json: second_payload,
        signature_base64: sign_payload_with_raw_key(archiver_priv, second_payload),
        actor_email: "archive@example.com"
      )

      second_reseal = request.key_signatures.archive_reseal.order(:id).last
      parsed_second = JSON.parse(second_reseal.payload_json)
      assert_equal 2, parsed_second["reseal_sequence"]
      assert_equal reseal_sigs.last.signature_sha256, parsed_second["previous_reseal_signature_sha256"]
      assert request.reload.verify_audit_chain
    ensure
      ActiveSupport::Notifications.unsubscribe(subscriber) if subscriber
    end
  end
end
