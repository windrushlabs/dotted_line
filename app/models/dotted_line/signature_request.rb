require "base64"
require "combine_pdf"
require "digest"
require "json"
require "pdf/reader"
require "securerandom"

module DottedLine
  class SignatureRequest < ApplicationRecord
    belongs_to :template, class_name: "DottedLine::Template", optional: true
    belongs_to :signable, polymorphic: true, optional: true

    has_one_attached :original_pdf
    has_one_attached :signed_pdf

    has_many :signers, -> { order(:signing_order, :id) }, class_name: "DottedLine::Signer", dependent: :destroy
    has_many :fields, -> { order(:page, :y, :x, :id) }, class_name: "DottedLine::Field", dependent: :destroy
    has_many :audit_events, -> { order(:sequence_number) }, class_name: "DottedLine::AuditEvent", dependent: :restrict_with_exception
    has_many :key_signatures, -> { order(:signed_at, :id) }, class_name: "DottedLine::KeySignature", dependent: :restrict_with_exception
    has_many :evidence_artifacts, -> { order(:id) }, class_name: "DottedLine::EvidenceArtifact", dependent: :destroy

    enum :status, %w[ draft sent completed declined voided ].index_by(&:itself)

    before_validation :default_title_from_pdf

    validates :title, presence: true
    validate :original_pdf_must_be_pdf

    def self.compute_merkle_root(sha256_digests)
      leaves = Array(sha256_digests).compact.reject(&:blank?).sort.map do |hex|
        Digest::SHA256.digest("\x00".b + hex.to_s.downcase)
      end
      return nil if leaves.empty?

      level = leaves
      while level.size > 1
        next_level = []
        level.each_slice(2) do |left, right|
          next_level << (right ? Digest::SHA256.digest("\x01".b + left + right) : left)
        end
        level = next_level
      end

      level.first.unpack1("H*")
    end

    def self.sign_programmatically!(pdf:, title:, signer_name:, signer_email:, role: "Signer", signing_key: nil, private_key: nil, secondary_signing_key: nil, secondary_private_key: nil, saved_signature: nil, fields: [], evidence: [], actor_email: nil, ip_address: nil, user_agent: nil)
      if signing_key.present? ^ private_key.present?
        raise SigningError, "Both signing_key and private_key are required for programmatic cryptographic signing"
      end
      if secondary_signing_key.present? ^ secondary_private_key.present?
        raise SigningError, "Both secondary_signing_key and secondary_private_key are required for hybrid programmatic signing"
      end
      if secondary_signing_key.present? && signing_key.nil?
        raise SigningError, "A primary signing_key and private_key are required for hybrid programmatic signing"
      end
      if signing_key.nil? && saved_signature.nil?
        raise SigningError, "Programmatic signing requires either a signing_key + private_key or a saved_signature"
      end

      normalized_signer_email = signer_email.to_s.strip.downcase
      if saved_signature && saved_signature.owner_email != normalized_signer_email
        raise SigningError, "Saved signature does not belong to #{normalized_signer_email}"
      end

      initiator_email = actor_email.to_s.strip.downcase.presence || normalized_signer_email
      uploaded_blobs = []
      signature_request = nil
      begin
        pdf_blob = upload_source_blob(pdf, default_filename: "document.pdf", default_content_type: "application/pdf", track: uploaded_blobs)
        evidence_blobs = evidence.map do |item|
          [ item, upload_source_blob(item[:file], default_filename: "artifact.bin", default_content_type: "application/octet-stream", track: uploaded_blobs) ]
        end

        transaction do
          signature_request = create!(title:)
          signature_request.original_pdf.attach(pdf_blob)

          evidence_blobs.each do |item, blob|
            signature_request.evidence_artifacts.create!(
              label: item[:label],
              kind: item[:kind] || "document",
              notes: item[:notes],
              uploaded_by_email: initiator_email,
              file: blob
            )
          end

          signer = signature_request.signers.create!(name: signer_name, email: normalized_signer_email, role:, auth_mode: "programmatic")

          field_values = {}
          fields.each do |f|
            created = signature_request.fields.create!(
              signer:,
              role:,
              field_type: f[:field_type],
              label: f[:label],
              required: f.key?(:required) ? f[:required] : true,
              page: f[:page] || 1,
              x: f[:x],
              y: f[:y],
              width: f[:width],
              height: f[:height]
            )

            raw_value = f[:value]
            coerced_value = raw_value.is_a?(TrueClass) || raw_value.is_a?(FalseClass) ? raw_value.to_s : raw_value

            if %w[signature initials].include?(created.field_type) && saved_signature
              field_values[created.id.to_s] = {
                value: coerced_value || saved_signature.text_value || signer_name,
                signature_data: f[:signature_data] || saved_signature.signature_data
              }.compact
            elsif f.key?(:value) || f.key?(:signature_data)
              field_values[created.id.to_s] = { value: coerced_value, signature_data: f[:signature_data] }.compact
            end
          end

          signature_request.send_out!(actor_email: initiator_email, ip_address:, user_agent:, deliver_invitations: false)

          if signing_key && private_key
            payload_json = build_programmatic_signing_payload(signature_request:, signer:, field_values:)
            sig_b64 = sign_payload_with_private_key(private_key:, key_type: signing_key.key_type, payload_json:)
            secondary_sig_b64 = if secondary_signing_key && secondary_private_key
              sign_payload_with_private_key(private_key: secondary_private_key, key_type: secondary_signing_key.key_type, payload_json:)
            end
            signer.complete_signing!(
              field_values:,
              consented: true,
              signing_key:,
              key_signature_base64: sig_b64,
              key_payload_json: payload_json,
              secondary_signing_key:,
              secondary_key_signature_base64: secondary_sig_b64,
              ip_address:,
              user_agent:,
              programmatic_actor_email: initiator_email,
              finalize: false
            )
          else
            signer.complete_signing!(
              field_values:,
              consented: true,
              ip_address:,
              user_agent:,
              programmatic_actor_email: initiator_email,
              finalize: false
            )
          end
        end
      rescue StandardError
        uploaded_blobs.each { |blob| blob.purge if blob.attachments.reload.none? }
        raise
      end

      signature_request.finalize_completion!(ip_address:, user_agent:)
      signature_request.reload
    end

    def self.seal_package!(title:, collector_key:, private_key:, secondary_collector_key: nil, secondary_private_key: nil, pdf: nil, evidence: [], ip_address: nil, user_agent: nil)
      if secondary_collector_key.present? ^ secondary_private_key.present?
        raise SigningError, "Both secondary_collector_key and secondary_private_key are required for hybrid package sealing"
      end

      uploaded_blobs = []
      package = nil
      begin
        pdf_blob = pdf ? upload_source_blob(pdf, default_filename: "package.pdf", default_content_type: "application/pdf", track: uploaded_blobs) : nil
        evidence_blobs = evidence.map do |item|
          [ item, upload_source_blob(item[:file], default_filename: "artifact.bin", default_content_type: "application/octet-stream", track: uploaded_blobs) ]
        end

        transaction do
          package = create!(title:)
          package.original_pdf.attach(pdf_blob) if pdf_blob

          evidence_blobs.each do |item, blob|
            package.evidence_artifacts.create!(
              label: item[:label],
              kind: item[:kind] || "photo",
              notes: item[:notes],
              uploaded_by_email: collector_key.owner_email,
              file: blob
            )
          end

          payload_json = package.collector_package_payload(collector_email: collector_key.owner_email)
          sig_b64 = sign_payload_with_private_key(private_key:, key_type: collector_key.key_type, payload_json:)
          secondary_sig_b64 = if secondary_collector_key && secondary_private_key
            sign_payload_with_private_key(private_key: secondary_private_key, key_type: secondary_collector_key.key_type, payload_json:)
          end
          package.seal_with_collector_key!(
            collector_key:,
            collector_signature_base64: sig_b64,
            collector_payload_json: payload_json,
            secondary_collector_key:,
            secondary_collector_signature_base64: secondary_sig_b64,
            collector_email: collector_key.owner_email,
            ip_address:,
            user_agent:,
            finalize: false
          )
        end
      rescue StandardError
        uploaded_blobs.each { |blob| blob.purge if blob.attachments.reload.none? }
        raise
      end

      package.finalize_completion!(ip_address:, user_agent:)
      package.reload
    end

    def self.build_programmatic_signing_payload(signature_request:, signer:, field_values:)
      AuditEvent.canonical_json(
        signature_request_id: signature_request.id,
        original_sha256: signature_request.original_sha256,
        package_merkle_root: signature_request.current_package_merkle_root,
        signer_id: signer.id,
        signer_email: signer.email,
        role: signer.role,
        consented: true,
        consented_at: Time.current.utc.iso8601(6),
        fields_sha256: Signer.compute_fields_sha256(signer.fields.to_a, field_values)
      )
    end
    private_class_method :build_programmatic_signing_payload

    def self.sign_payload_with_private_key(private_key:, key_type:, payload_json:)
      unless SigningKey.algorithm_supported?(key_type)
        raise SigningError, "Post-quantum signing (#{key_type}) requires OpenSSL 3.5+ (this host has #{OpenSSL::OPENSSL_LIBRARY_VERSION})"
      end

      pkey = private_key.is_a?(OpenSSL::PKey::PKey) ? private_key : OpenSSL::PKey.read(private_key.to_s)
      raw_sig = case key_type.to_s
      when "ed25519", *SigningKey::POST_QUANTUM_KEY_TYPES
        pkey.sign(nil, payload_json.to_s)
      when "x509_rsa", "x509_ecdsa"
        pkey.sign("SHA256", payload_json.to_s)
      else
        raise SigningError, "Programmatic private-key signing supports ed25519, x509_rsa, x509_ecdsa, ml_dsa_44, ml_dsa_65, ml_dsa_87, and slh_dsa keys"
      end
      Base64.strict_encode64(raw_sig)
    rescue OpenSSL::PKey::PKeyError => e
      raise SigningError, "Invalid private key: #{e.message}"
    end
    private_class_method :sign_payload_with_private_key

    def self.upload_source_blob(source, default_filename:, default_content_type:, track:)
      return source if source.is_a?(ActiveStorage::Blob)

      blob = case source
      when Hash
        hash = source.symbolize_keys
        ActiveStorage::Blob.create_and_upload!(
          io: hash.fetch(:io),
          filename: hash[:filename] || default_filename,
          content_type: hash[:content_type] || default_content_type
        )
      when String
        ActiveStorage::Blob.create_and_upload!(
          io: StringIO.new(source),
          filename: default_filename,
          content_type: default_content_type
        )
      else
        ActiveStorage::Blob.create_and_upload!(
          io: source,
          filename: default_filename,
          content_type: default_content_type
        )
      end
      track << blob
      blob
    end
    private_class_method :upload_source_blob

    def self.create_from_template!(template, title: nil, message: nil, signable: nil, signers_attributes: [])
      transaction do
        signature_request = new(
          template:,
          title: title.presence || template.title,
          message:,
          signable:
        )

        if template.pdf.attached?
          pdf_bytes = template.pdf.download
          signature_request.original_pdf.attach(
            io: StringIO.new(pdf_bytes),
            filename: template.pdf.filename.to_s,
            content_type: "application/pdf"
          )
        end

        signature_request.save!

        created_signers = signers_attributes.map do |attrs|
          signature_request.signers.create!(attrs)
        end

        signers_by_role = created_signers.group_by { |s| s.role.to_s.strip.downcase }
        template.fields.each do |template_field|
          matched_signer = signers_by_role[template_field.role.to_s.strip.downcase]&.first
          signature_request.fields.create!(
            signer: matched_signer,
            role: template_field.role,
            field_type: template_field.field_type,
            label: template_field.label,
            required: template_field.required,
            page: template_field.page,
            x: template_field.x,
            y: template_field.y,
            width: template_field.width,
            height: template_field.height
          )
        end

        signature_request.record_audit_event!(
          event_type: "signature_request_created",
          payload: { template_id: template.id, title: signature_request.title }
        )

        signature_request
      end
    end

    def current_signing_order
      signers.where(status: %w[pending notified]).minimum(:signing_order)
    end

    def evidence_mutable?
      draft? || (sent? && !signers.where.not(signed_at: nil).exists? && key_signatures.none?)
    end

    def current_package_merkle_root(original_digest: original_sha256)
      package_merkle_root_for(evidence_artifacts.order(:id).to_a, original_digest:)
    end

    def package_merkle_root_for(artifacts, original_digest: original_sha256)
      effective_original_sha256 = original_digest.presence || (original_pdf.attached? ? Digest::SHA256.hexdigest(original_pdf.download) : nil)
      digests = []
      digests << effective_original_sha256 if effective_original_sha256.present?
      digests.concat(Array(artifacts).map(&:sha256))
      self.class.compute_merkle_root(digests)
    end

    def refresh_package_manifest!(original_digest: original_sha256)
      manifest_json, manifest_sha256, merkle_root = build_package_manifest(original_digest:)
      update!(
        package_manifest_json: manifest_json,
        package_manifest_sha256: manifest_sha256,
        package_merkle_root: merkle_root
      )
      merkle_root
    end

    def build_package_manifest(original_digest: original_sha256)
      effective_original_sha256 = original_digest.presence || (original_pdf.attached? ? Digest::SHA256.hexdigest(original_pdf.download) : nil)
      artifacts = evidence_artifacts.order(:id).to_a
      merkle_digests = []
      merkle_digests << effective_original_sha256 if effective_original_sha256.present?
      merkle_digests.concat(artifacts.map(&:sha256))
      merkle_root = self.class.compute_merkle_root(merkle_digests)

      manifest = {
        "signature_request_id" => id,
        "title" => title,
        "original_pdf" => effective_original_sha256 ? {
          "filename" => original_pdf.attached? ? original_pdf.filename.to_s : nil,
          "byte_size" => original_pdf.attached? ? original_pdf.blob.byte_size : nil,
          "sha256" => effective_original_sha256
        }.compact : nil,
        "evidence_artifacts" => artifacts.map(&:manifest_entry),
        "merkle_root" => merkle_root,
        "signers" => signers.order(:signing_order, :id).map do |s|
          {
            "id" => s.id,
            "name" => s.name,
            "email" => s.email,
            "role" => s.role,
            "auth_mode" => s.auth_mode,
            "status" => s.status,
            "signed_at" => s.signed_at&.utc&.iso8601(6),
            "auth_verified_at" => s.auth_verified_at&.utc&.iso8601(6),
            "auth_metadata" => (s.auth_metadata || {}).presence
          }.compact
        end,
        "key_signatures" => key_signatures.includes(:signing_key).order(:signed_at, :id).map do |ks|
          {
            "id" => ks.id,
            "role" => ks.role,
            "hybrid_group" => ks.hybrid_group,
            "algorithm" => ks.algorithm,
            "signing_key_fingerprint_sha256" => ks.signing_key.fingerprint_sha256,
            "payload_sha256" => ks.payload_sha256,
            "signature_sha256" => ks.signature_sha256,
            "signed_at" => ks.signed_at.utc.iso8601(6)
          }.compact
        end
      }.compact

      json = AuditEvent.canonical_json(manifest)
      [ json, Digest::SHA256.hexdigest(json), merkle_root ]
    end

    def collector_package_payload(collector_email:, attested_at: Time.current.utc)
      effective_original_sha256 = original_sha256.presence || (original_pdf.attached? ? Digest::SHA256.hexdigest(original_pdf.download) : nil)
      artifacts = evidence_artifacts.order(:id).to_a
      digests = []
      digests << effective_original_sha256 if effective_original_sha256.present?
      digests.concat(artifacts.map(&:sha256))

      AuditEvent.canonical_json(
        purpose: "collector_package_seal",
        signature_request_id: id,
        original_sha256: effective_original_sha256,
        artifact_hashes: artifacts.map(&:sha256),
        package_merkle_root: self.class.compute_merkle_root(digests),
        collector_email: collector_email.to_s.strip.downcase,
        attested_at: attested_at.utc.iso8601(6)
      )
    end

    def seal_with_collector_key!(collector_key:, collector_signature_base64:, collector_payload_json:, collector_email:, secondary_collector_key: nil, secondary_collector_signature_base64: nil, ip_address: nil, user_agent: nil, finalize: true)
      raise SigningError, "Only draft packages can be sealed directly by a collector" unless draft?
      raise SigningError, "Collector-only sealing requires zero external signers" if signers.any?
      raise SigningError, "Attach a PDF or at least one evidence artifact before sealing" unless original_pdf.attached? || evidence_artifacts.any?
      raise SigningError, "An active collector signing key is required" unless collector_key

      expected_collector_email = collector_email.to_s.strip.downcase.presence
      raise SigningError, "Collector email is required to seal packages" unless expected_collector_email

      prepared, prepared_secondary = KeySignature.prepare_hybrid_pair!(
        primary_key: collector_key,
        primary_signature_base64: collector_signature_base64,
        payload_json: collector_payload_json,
        expected_owner_email: expected_collector_email,
        secondary_key: secondary_collector_key,
        secondary_signature_base64: secondary_collector_signature_base64
      )

      expected_blob_id = original_pdf.attached? ? original_pdf.blob_id : nil
      pdf_bytes = expected_blob_id ? original_pdf.download : nil
      validate_pdf_bytes!(pdf_bytes) if pdf_bytes
      computed_original_sha256 = pdf_bytes ? Digest::SHA256.hexdigest(pdf_bytes) : nil

      with_lock do
        reload
        raise SigningError, "Only draft packages can be sealed directly by a collector" unless draft?
        raise SigningError, "Collector-only sealing requires zero external signers" if signers.any?
        current_blob_id = original_pdf.attached? ? original_pdf.blob_id : nil
        raise SigningError, "The PDF changed while preparing to seal. Please try again." unless current_blob_id == expected_blob_id

        artifacts = evidence_artifacts.order(:id).to_a
        raise SigningError, "Attach a PDF or at least one evidence artifact before sealing" unless original_pdf.attached? || artifacts.any?

        expected_hashes = artifacts.map(&:sha256)
        digests = []
        digests << computed_original_sha256 if computed_original_sha256.present?
        digests.concat(expected_hashes)
        expected_merkle = self.class.compute_merkle_root(digests)

        parsed_payload = begin
          JSON.parse(prepared[:payload_json])
        rescue JSON::ParserError
          raise SigningError, "Invalid collector package payload"
        end

        valid_binding = parsed_payload.is_a?(Hash) &&
          parsed_payload["purpose"] == "collector_package_seal" &&
          parsed_payload["signature_request_id"] == id &&
          parsed_payload["original_sha256"] == computed_original_sha256 &&
          parsed_payload["artifact_hashes"] == expected_hashes &&
          parsed_payload["package_merkle_root"] == expected_merkle &&
          parsed_payload["collector_email"].to_s.strip.downcase == collector_key.owner_email

        raise SigningError, "Collector package payload does not match current package artifacts" unless valid_binding

        now = Time.current.utc
        update!(status: "sent", sent_at: now, original_sha256: computed_original_sha256)

        hybrid_group = prepared_secondary ? SecureRandom.uuid : nil
        KeySignature.lock_keys!(collector_key, secondary_collector_key)
        ks = KeySignature.record!(
          signature_request: self,
          signing_key: collector_key,
          expected_owner_email: expected_collector_email,
          role: "collector_attestation",
          hybrid_group:,
          lock_key: false,
          prepared:,
          signed_at: now,
          actor_email: collector_key.owner_email,
          ip_address:,
          user_agent:,
          extra_audit_payload: { package_merkle_root: expected_merkle }
        )

        secondary_ks = if prepared_secondary
          KeySignature.record!(
            signature_request: self,
            signing_key: secondary_collector_key,
            expected_owner_email: expected_collector_email,
            role: "collector_attestation",
            hybrid_group:,
            lock_key: false,
            prepared: prepared_secondary,
            signed_at: now,
            actor_email: collector_key.owner_email,
            ip_address:,
            user_agent:,
            extra_audit_payload: { package_merkle_root: expected_merkle }
          )
        end

        manifest_json, manifest_sha256, merkle_root = build_package_manifest(original_digest: computed_original_sha256)
        update!(
          package_manifest_json: manifest_json,
          package_manifest_sha256: manifest_sha256,
          package_merkle_root: merkle_root
        )

        seal_audit_payload = {
          collector_email: collector_key.owner_email,
          collector_name: collector_key.owner_name,
          collector_key_fingerprint_sha256: collector_key.fingerprint_sha256,
          key_signature_id: ks.id,
          artifact_count: artifacts.size,
          package_merkle_root: merkle_root
        }
        if secondary_ks
          seal_audit_payload[:hybrid_group] = hybrid_group
          seal_audit_payload[:secondary_collector_key_fingerprint_sha256] = secondary_collector_key.fingerprint_sha256
          seal_audit_payload[:secondary_key_signature_id] = secondary_ks.id
        end

        record_audit_event!(
          event_type: "package_sealed_by_collector",
          actor_email: collector_key.owner_email,
          ip_address:,
          user_agent:,
          payload: seal_audit_payload
        )
      end

      finalize_completion!(ip_address:, user_agent:) if finalize
      self
    end

    def archive_reseal_payload(actor_email:, resealed_at: Time.current.utc)
      latest_reseal = key_signatures.archive_reseal.reorder(signed_at: :desc, id: :desc).first
      reseal_sequence = audit_events.where(event_type: "archive_resealed").count + 1

      AuditEvent.canonical_json(
        purpose: "archive_reseal",
        signature_request_id: id,
        original_sha256:,
        signed_sha256:,
        package_manifest_sha256:,
        package_merkle_root:,
        audit_chain_head_sha256:,
        previous_reseal_signature_sha256: latest_reseal&.signature_sha256,
        reseal_sequence:,
        actor_email: actor_email.to_s.strip.downcase,
        resealed_at: resealed_at.utc.iso8601(6)
      )
    end

    def reseal_archive!(signing_key:, signature_base64: nil, payload_json: nil, private_key: nil, secondary_signing_key: nil, secondary_signature_base64: nil, secondary_private_key: nil, actor_email: nil, ip_address: nil, user_agent: nil)
      raise SigningError, "Only completed signature requests can be archive re-sealed" unless completed?
      raise SigningError, "An active signing key is required to re-seal an archive" unless signing_key

      expected_actor_email = actor_email.to_s.strip.downcase.presence || signing_key.owner_email

      if private_key.present?
        raise SigningError, "Pass either private_key or detached signature_base64/payload_json, not both" if signature_base64.present? || payload_json.present?
        if secondary_signing_key.present? ^ secondary_private_key.present?
          raise SigningError, "Both secondary_signing_key and secondary_private_key are required for hybrid archive re-sealing"
        end

        payload_json = archive_reseal_payload(actor_email: expected_actor_email)
        signature_base64 = self.class.send(:sign_payload_with_private_key, private_key:, key_type: signing_key.key_type, payload_json:)
        if secondary_signing_key && secondary_private_key
          secondary_signature_base64 = self.class.send(:sign_payload_with_private_key, private_key: secondary_private_key, key_type: secondary_signing_key.key_type, payload_json:)
        end
      elsif secondary_private_key.present?
        raise SigningError, "Pass either private_key or detached signatures consistently for hybrid archive re-sealing"
      end

      prepared, prepared_secondary = KeySignature.prepare_hybrid_pair!(
        primary_key: signing_key,
        primary_signature_base64: signature_base64,
        payload_json:,
        expected_owner_email: expected_actor_email,
        secondary_key: secondary_signing_key,
        secondary_signature_base64:
      )

      recorded_signatures = []
      reseal_sequence = nil
      hybrid_group = nil

      with_lock do
        reload
        raise SigningError, "Only completed signature requests can be archive re-sealed" unless completed?

        latest_reseal = key_signatures.archive_reseal.reorder(signed_at: :desc, id: :desc).first
        reseal_sequence = audit_events.where(event_type: "archive_resealed").count + 1
        previous_audit_head = audit_chain_head_sha256

        parsed_payload = begin
          JSON.parse(prepared[:payload_json])
        rescue JSON::ParserError
          raise SigningError, "Invalid archive re-seal payload"
        end

        valid_binding = parsed_payload.is_a?(Hash) &&
          parsed_payload["purpose"] == "archive_reseal" &&
          parsed_payload["signature_request_id"] == id &&
          parsed_payload["original_sha256"] == original_sha256 &&
          parsed_payload["signed_sha256"] == signed_sha256 &&
          parsed_payload["package_manifest_sha256"] == package_manifest_sha256 &&
          parsed_payload["package_merkle_root"] == package_merkle_root &&
          parsed_payload["audit_chain_head_sha256"] == previous_audit_head &&
          parsed_payload["previous_reseal_signature_sha256"] == latest_reseal&.signature_sha256 &&
          parsed_payload["reseal_sequence"] == reseal_sequence &&
          parsed_payload["actor_email"].to_s.strip.downcase == signing_key.owner_email

        raise SigningError, "Archive re-seal payload does not match current completed package state" unless valid_binding

        now = Time.current.utc
        hybrid_group = prepared_secondary ? SecureRandom.uuid : nil
        KeySignature.lock_keys!(signing_key, secondary_signing_key)

        recorded_signatures << KeySignature.record!(
          signature_request: self,
          signing_key:,
          expected_owner_email: expected_actor_email,
          role: "archive_reseal",
          hybrid_group:,
          lock_key: false,
          prepared:,
          signed_at: now,
          actor_email: expected_actor_email,
          ip_address:,
          user_agent:,
          extra_audit_payload: { reseal_sequence:, package_manifest_sha256:, audit_chain_head_sha256: previous_audit_head }
        )

        if prepared_secondary
          recorded_signatures << KeySignature.record!(
            signature_request: self,
            signing_key: secondary_signing_key,
            expected_owner_email: expected_actor_email,
            role: "archive_reseal",
            hybrid_group:,
            lock_key: false,
            prepared: prepared_secondary,
            signed_at: now,
            actor_email: expected_actor_email,
            ip_address:,
            user_agent:,
            extra_audit_payload: { reseal_sequence:, package_manifest_sha256:, audit_chain_head_sha256: previous_audit_head }
          )
        end

        record_audit_event!(
          event_type: "archive_resealed",
          actor_email: expected_actor_email,
          ip_address:,
          user_agent:,
          payload: {
            reseal_sequence:,
            key_signature_ids: recorded_signatures.map(&:id),
            algorithms: recorded_signatures.map(&:algorithm),
            signing_key_fingerprints: recorded_signatures.map { |ks| ks.signing_key.fingerprint_sha256 },
            hybrid_group:,
            tsa_timestamped: recorded_signatures.any? { |ks| ks.tsa_token.present? },
            signed_sha256:,
            package_manifest_sha256:,
            previous_audit_chain_head_sha256: previous_audit_head
          }.compact
        )
      end

      DottedLine.instrument(
        "signature_request.archive_resealed",
        signature_request_id: id,
        reseal_sequence:,
        key_signature_ids: recorded_signatures.map(&:id),
        hybrid_group:,
        audit_chain_head_sha256:
      )

      self
    end

    def record_audit_event!(event_type:, actor_email: nil, signer: nil, ip_address: nil, user_agent: nil, payload: {})
      with_lock do
        last_event = audit_events.reorder(sequence_number: :desc).first
        sequence_number = last_event ? last_event.sequence_number + 1 : 1
        previous_event_hash = last_event ? last_event.event_hash : AuditEvent::GENESIS_HASH

        event = audit_events.create!(
          signer:,
          sequence_number:,
          event_type:,
          actor_email:,
          ip_address:,
          user_agent:,
          original_sha256:,
          payload: payload || {},
          previous_event_hash:
        )

        update!(audit_chain_head_sha256: event.event_hash)
        event
      end
    end

    def verify_audit_chain
      events = audit_events.order(:sequence_number).to_a
      return audit_chain_head_sha256.nil? if events.empty?

      expected_previous = AuditEvent::GENESIS_HASH
      events.each_with_index do |event, index|
        return false unless event.sequence_number == index + 1
        return false unless event.previous_event_hash == expected_previous
        return false unless event.valid_hash?

        expected_previous = event.event_hash
      end

      audit_chain_head_sha256.present? && ActiveSupport::SecurityUtils.secure_compare(audit_chain_head_sha256, expected_previous)
    end

    def send_out!(actor_email: nil, ip_address: nil, user_agent: nil, deliver_invitations: true)
      raise SigningError, "Attach a PDF before sending" unless original_pdf.attached?

      notifications = []
      expected_blob_id = original_pdf.blob_id
      pdf_bytes = original_pdf.download
      page_count = validate_pdf_bytes!(pdf_bytes)

      with_lock do
        reload
        raise SigningError, "Only draft signature requests can be sent" unless draft?
        raise SigningError, "The PDF changed while preparing to send. Please try again." unless original_pdf.attached? && original_pdf.blob_id == expected_blob_id
        raise SigningError, "Add at least one signer before sending" if signers.empty?
        raise SigningError, "Assign every field to a signer before sending" if fields.where(signer_id: nil).exists?
        raise SigningError, "A field is placed on a page that is not in the PDF" if fields.maximum(:page).to_i > page_count

        now = Time.current.utc
        computed_original_sha256 = Digest::SHA256.hexdigest(pdf_bytes)
        manifest_json, manifest_sha256, merkle_root = build_package_manifest(original_digest: computed_original_sha256)

        update!(
          status: "sent",
          sent_at: now,
          original_sha256: computed_original_sha256,
          package_manifest_json: manifest_json,
          package_manifest_sha256: manifest_sha256,
          package_merkle_root: merkle_root
        )

        record_audit_event!(
          event_type: "signature_request_sent",
          actor_email:,
          ip_address:,
          user_agent:,
          payload: {
            signer_count: signers.count,
            artifact_count: evidence_artifacts.count,
            package_merkle_root: merkle_root,
            title:
          }.compact
        )

        first_order = signers.minimum(:signing_order)
        notifications = notify_signing_wave!(first_order)
      end

      DottedLine.instrument(
        "signature_request.sent",
        signature_request_id: id,
        status:,
        signer_ids: notifications.map { |signer, _| signer.id }
      )

      if deliver_invitations
        notifications.each do |signer, raw_token|
          next if signer.in_person? || signer.programmatic?

          SignerMailer.invitation(signer, raw_token).deliver_now
        end
      end

      notifications.map(&:first)
    end

    def void!(actor_email: nil, ip_address: nil, user_agent: nil)
      with_lock do
        raise SigningError, "Only a signature request that is out for signing can be voided" unless sent?
        raise SigningError, "Everyone has signed this request, so it can no longer be voided" if ready_to_finalize?

        update!(status: "voided")
        record_audit_event!(event_type: "signature_request_voided", actor_email:, ip_address:, user_agent:)
      end

      DottedLine.instrument("signature_request.voided", signature_request_id: id, actor_email:)

      self
    end

    def advance_after_signer!
      remaining = signers.where(status: %w[pending notified])
      return [ [], true ] if remaining.empty?

      next_order = remaining.minimum(:signing_order)
      still_waiting_in_current_wave = remaining.where(signing_order: next_order, status: "notified").exists?
      return [ [], false ] if still_waiting_in_current_wave

      notifications = notify_signing_wave!(next_order)
      [ notifications, false ]
    end

    def ready_to_finalize?
      return false unless sent?

      if signers.any?
        signers.all?(&:signed?)
      else
        key_signatures.where(role: "collector_attestation").exists?
      end
    end

    def finalize_completion!(ip_address: nil, user_agent: nil)
      reload
      return self if completed? && signed_pdf.attached?
      raise SigningError, "Every signer must sign before the signature request can be sealed" unless ready_to_finalize?

      manifest_json, manifest_sha256, merkle_root = build_package_manifest
      update!(
        package_manifest_json: manifest_json,
        package_manifest_sha256: manifest_sha256,
        package_merkle_root: merkle_root
      )

      stamped_bytes = DottedLine.configuration.resolved_pdf_stamper.stamp(signature_request: self)
      seal_result = DottedLine.configuration.resolved_pdf_sealer.seal(pdf_bytes: stamped_bytes, signature_request: self)

      final_bytes = seal_result.pdf_bytes
      final_sha256 = Digest::SHA256.hexdigest(final_bytes)
      signed_blob = ActiveStorage::Blob.create_and_upload!(
        io: StringIO.new(final_bytes),
        filename: signed_pdf_filename,
        content_type: "application/pdf"
      )
      now = Time.current.utc

      with_lock do
        reload
        return self if completed? && signed_pdf.attached?

        signed_pdf.attach(signed_blob)

        update!(
          status: "completed",
          completed_at: now,
          signed_sha256: final_sha256,
          tsa_token: seal_result.tsa_token
        )

        record_audit_event!(
          event_type: "signature_request_sealed",
          ip_address:,
          user_agent:,
          payload: {
            signed_sha256: final_sha256,
            package_manifest_sha256: manifest_sha256,
            package_merkle_root: merkle_root,
            pkcs7_signed: seal_result.pkcs7_signed,
            tsa_timestamped: seal_result.tsa_token.present?
          }.compact
        )

        record_audit_event!(
          event_type: "signature_request_completed",
          ip_address:,
          user_agent:,
          payload: {
            completed_at: now.iso8601(6),
            signed_sha256: final_sha256,
            package_manifest_sha256: manifest_sha256,
            package_merkle_root: merkle_root
          }.compact
        )
      end

      DottedLine.instrument(
        "signature_request.completed",
        signature_request_id: id,
        signed_sha256:,
        audit_chain_head_sha256:,
        package_manifest_sha256:,
        package_merkle_root:,
        completed_at:
      )

      completion_recipients.each do |recipient_email|
        SignatureRequestMailer.completed(self, recipient_email).deliver_later
      end

      self
    end

    def signed_pdf_filename
      base = original_pdf.attached? ? File.basename(original_pdf.filename.to_s, ".*") : "package-#{id}"
      "#{base}-signed.pdf"
    end

    def completion_recipients
      emails = signers.pluck(:email)
      sender_email = audit_events.where(event_type: %w[signature_request_sent package_sealed_by_collector]).pick(:actor_email)
      emails << sender_email if sender_email.present?
      emails.map { |e| e.to_s.strip.downcase }.reject(&:blank?).uniq
    end

    private

    def validate_pdf_bytes!(pdf_bytes)
      reader = PDF::Reader.new(StringIO.new(pdf_bytes))
      raise SigningError, "This PDF is password-protected or restricted. Upload an unprotected copy." if reader.objects.encrypted?

      CombinePDF.parse(pdf_bytes) if DottedLine.configuration.resolved_pdf_stamper.is_a?(PdfStampers::PrawnCombinePdf)
      reader.page_count
    rescue PDF::Reader::MalformedPDFError, PDF::Reader::UnsupportedFeatureError
      raise SigningError, "This PDF could not be read. Upload a different file."
    rescue CombinePDF::ParsingError
      raise SigningError, "This PDF cannot be stamped with signatures, usually because it has layers. Upload a flattened copy."
    end

    def default_title_from_pdf
      return if title.present? || !original_pdf.attached?

      self.title = File.basename(original_pdf.filename.to_s, File.extname(original_pdf.filename.to_s))
    end

    def notify_signing_wave!(order)
      wave_signers = signers.where(signing_order: order, status: "pending").order(:id).to_a
      wave_signers.map do |signer|
        if signer.programmatic?
          signer.update!(status: "notified", notified_at: Time.current.utc)
          next [ signer, nil ]
        end

        raw_token = signer.in_person? ? nil : signer.issue_token!
        signer.update!(status: "notified", notified_at: Time.current.utc)
        record_audit_event!(
          event_type: "signer_notified",
          signer:,
          payload: { signing_order: order, auth_mode: signer.auth_mode, delivery: signer.in_person? ? "in_person" : "email" }
        )
        [ signer, raw_token ]
      end
    end

    def original_pdf_must_be_pdf
      return unless original_pdf.attached?
      return if original_pdf.blob.content_type == "application/pdf"

      errors.add(:original_pdf, "must be a PDF file")
    end
  end
end
