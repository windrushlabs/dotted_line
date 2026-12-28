require "base64"
require "digest"
require "json"
require "securerandom"

module DottedLine
  class Signer < ApplicationRecord
    KEY_AUTH_CHALLENGE_TTL = 10.minutes

    belongs_to :signature_request, class_name: "DottedLine::SignatureRequest"

    has_many :fields, -> { order(:page, :y, :x, :id) }, class_name: "DottedLine::Field", dependent: :nullify
    has_many :audit_events, class_name: "DottedLine::AuditEvent", dependent: :restrict_with_exception
    has_many :key_signatures, -> { order(:signed_at, :id) }, class_name: "DottedLine::KeySignature", dependent: :restrict_with_exception

    enum :status, %w[ pending notified signed declined ].index_by(&:itself)
    enum :auth_mode, %w[ email_link email_otp sms_otp in_person key programmatic ].index_by(&:itself)

    normalizes :email, with: ->(value) { value.to_s.strip.downcase }
    normalizes :phone_number, with: ->(value) { value.to_s.strip.presence }

    validates :name, :email, :role, presence: true
    validates :email, format: { with: URI::MailTo::EMAIL_REGEXP }, uniqueness: { scope: :signature_request_id }
    validates :signing_order, numericality: { only_integer: true, greater_than: 0 }
    validates :phone_number, presence: true, format: { with: /\A\+[1-9]\d{6,14}\z/, message: "must be in E.164 format (for example +15551234567)" }, if: :sms_otp?
    validate :sms_adapter_must_be_configured, if: -> { sms_otp? && (new_record? || will_save_change_to_auth_mode?) }

    def self.digest_token(raw_token)
      Digest::SHA256.hexdigest(raw_token.to_s)
    end

    def self.find_by_raw_token(raw_token)
      return nil if raw_token.blank?

      joins(:signature_request).merge(SignatureRequest.not_voided).find_by(token_digest: digest_token(raw_token))
    end

    def self.compute_fields_sha256(fields_list, field_values = {})
      normalized_values = (field_values || {}).stringify_keys
      projected = fields_list.map do |field|
        submitted = normalized_values[field.id.to_s]
        attrs = submitted.is_a?(Hash) ? submitted.stringify_keys : {}
        {
          id: field.id,
          value: attrs.key?("value") ? attrs["value"] : field.value,
          signature_data: attrs.key?("signature_data") ? attrs["signature_data"] : field.signature_data
        }
      end

      Digest::SHA256.hexdigest(AuditEvent.canonical_json(projected))
    end

    def self.normalize_gps(gps)
      raw = gps.is_a?(Hash) ? gps.stringify_keys : {}
      requested_status = raw["status"].to_s
      captured_at = begin
        val = raw["captured_at"]
        parsed = val.is_a?(Time) || val.is_a?(ActiveSupport::TimeWithZone) ? val : (val.present? ? Time.iso8601(val.to_s) : nil)
        (parsed || Time.current).utc.iso8601
      rescue ArgumentError
        Time.current.utc.iso8601
      end

      lat = Float(raw["latitude"], exception: false)
      lng = Float(raw["longitude"], exception: false)
      acc = Float(raw["accuracy_meters"], exception: false)

      if requested_status == "captured" && lat && lng && lat.finite? && lng.finite? && lat.between?(-90.0, 90.0) && lng.between?(-180.0, 180.0)
        result = {
          "status" => "captured",
          "latitude" => lat.round(7),
          "longitude" => lng.round(7),
          "captured_at" => captured_at
        }
        result["accuracy_meters"] = acc.round(2) if acc && acc.finite? && acc >= 0
        result
      else
        status = %w[denied unavailable].include?(requested_status) ? requested_status : "unavailable"
        result = { "status" => status, "captured_at" => captured_at }
        reason = raw["reason"].to_s.strip.presence
        result["reason"] = reason if reason
        result
      end
    end

    def issue_token!
      raw_token = SecureRandom.urlsafe_base64(32)
      update!(token_digest: self.class.digest_token(raw_token))
      raw_token
    end

    def resend_invitation!(actor_email: nil, ip_address: nil, user_agent: nil)
      raise SigningError, "In-person signers use a collector-hosted session instead of email invitations" if in_person?
      raise SigningError, "Programmatic signers do not use email invitations" if programmatic?

      raw_token = nil
      signature_request.with_lock do
        reload
        raise SigningError, "Only a signer who is waiting to sign can be sent a new link" unless can_sign?
        raw_token = issue_token!
        signature_request.record_audit_event!(event_type: "signer_notified", signer: self, actor_email:, ip_address:, user_agent:, payload: { signing_order:, auth_mode:, resent: true })
      end
      SignerMailer.invitation(self, raw_token).deliver_now
      self
    end

    def otp_mode?
      email_otp? || sms_otp?
    end

    def otp_required?
      otp_mode? && otp_verified_at.nil?
    end

    def key_auth_required?
      key? && auth_verified_at.nil?
    end

    def issue_otp!(ip_address: nil, user_agent: nil)
      raw_code = format("%06d", SecureRandom.random_number(1_000_000))
      yield raw_code if block_given?
      update!(
        otp_code_digest: otp_digest(raw_code),
        otp_sent_at: Time.current,
        otp_attempts: 0
      )
      record_otp_event("otp_sent", ip_address:, user_agent:)
      raw_code
    end

    def deliver_otp!(ip_address: nil, user_agent: nil)
      raise SigningError, "One-time code verification is not enabled for this signer" unless otp_mode?

      if sms_otp?
        adapter = DottedLine.configuration.sms_adapter
        raise ConfigurationError, "SMS adapter is not configured" unless adapter

        raw_code = format("%06d", SecureRandom.random_number(1_000_000))
        delivery_result = with_delivery_errors { adapter.call(phone_number:, code: raw_code, signer: self) }
        update!(
          otp_code_digest: otp_digest(raw_code),
          otp_sent_at: Time.current,
          otp_attempts: 0
        )

        meta = normalize_sms_delivery_result(delivery_result)
        if signed_at.nil?
          update!(auth_metadata: (auth_metadata || {}).merge("sms_delivery" => meta, "phone_last4" => phone_number.to_s.last(4)))
        end
        record_otp_event("otp_sent", ip_address:, user_agent:, extra_payload: meta.merge("phone_last4" => phone_number.to_s.last(4)))
        meta
      else
        issue_otp!(ip_address:, user_agent:) do |raw_code|
          with_delivery_errors { SignerMailer.otp_code(self, raw_code).deliver_now }
        end
        { "channel" => "email" }
      end
    end

    def verify_otp!(submitted_code, ip_address: nil, user_agent: nil)
      now = Time.current.utc
      verified = with_lock do
        next false unless otp_mode? && otp_code_digest.present? && !otp_expired? && !otp_locked?

        if ActiveSupport::SecurityUtils.secure_compare(otp_code_digest, otp_digest(submitted_code.to_s.strip))
          first_verified_at = auth_verified_at || now
          updated_attrs = {
            otp_verified_at: otp_verified_at || now,
            auth_verified_at: first_verified_at,
            otp_code_digest: nil,
            otp_attempts: 0
          }
          if signed_at.nil?
            updated_attrs[:auth_metadata] = (auth_metadata || {}).merge("verified_at" => first_verified_at.utc.iso8601(6), "auth_mode" => auth_mode)
          end
          update!(updated_attrs)
        else
          increment!(:otp_attempts)
          false
        end
      end

      if verified
        extra = { "verified_at" => (auth_verified_at || now).utc.iso8601(6) }
        extra["sms_delivery"] = auth_metadata["sms_delivery"] if auth_metadata.is_a?(Hash) && auth_metadata["sms_delivery"].present?
        record_otp_event("otp_verified", ip_address:, user_agent:, extra_payload: extra)
      end
      verified
    end

    def issue_key_auth_challenge!
      raise SigningError, "Cryptographic key authentication is not enabled for this signer" unless key?

      nonce = SecureRandom.urlsafe_base64(32)
      update!(auth_challenge_nonce: nonce, auth_challenge_issued_at: Time.current.utc)
      key_auth_payload(nonce:)
    end

    def key_auth_payload(nonce: auth_challenge_nonce)
      AuditEvent.canonical_json(
        purpose: "signer_auth",
        signature_request_id:,
        signer_id: id,
        signer_email: email,
        nonce: nonce.to_s
      )
    end

    def key_auth_challenge_expired?
      auth_challenge_nonce.blank? || auth_challenge_issued_at.nil? || auth_challenge_issued_at < KEY_AUTH_CHALLENGE_TTL.ago
    end

    def verify_key_auth_assertion!(signing_key:, signature_base64:, authenticator_data_base64: nil, client_data_json: nil, ip_address: nil, user_agent: nil)
      raise SigningError, "Cryptographic key authentication is not enabled for this signer" unless key?
      raise SigningError, "Signing key does not belong to this signer" unless signing_key&.owner_email == email
      raise SigningError, "Authentication challenge has expired. Request a new challenge." if key_auth_challenge_expired?

      normalized_sig = signature_base64.to_s.gsub(/\s+/, "")
      signature_bytes = decode_strict_base64!(normalized_sig, "Invalid base64 authentication signature")
      normalized_auth = authenticator_data_base64.to_s.gsub(/\s+/, "").presence
      auth_data = normalized_auth ? decode_strict_base64!(normalized_auth, "Invalid base64 authenticator data") : nil

      now = Time.current.utc
      verified_meta = nil

      signature_request.with_lock do
        reload
        signing_key.lock!
        raise SigningError, "This signing key has been revoked and cannot be used to authenticate" if signing_key.revoked?
        raise SigningError, "This signing key has been rotated and cannot be used to authenticate" if signing_key.rotated?
        raise SigningError, "Authentication challenge has expired. Request a new challenge." if key_auth_challenge_expired?

        payload_json = key_auth_payload(nonce: auth_challenge_nonce)
        unless signing_key.verify_signature(payload_json, signature_bytes, authenticator_data: auth_data, client_data_json:)
          raise SigningError, "Cryptographic key authentication failed"
        end

        first_verified_at = auth_verified_at || now
        verified_meta = {
          "auth_mode" => auth_mode,
          "signing_key_id" => signing_key.id,
          "signing_key_label" => signing_key.label,
          "signing_key_fingerprint_sha256" => signing_key.fingerprint_sha256,
          "key_algorithm" => signing_key.algorithm_name,
          "verified_at" => first_verified_at.utc.iso8601(6)
        }

        updated_attrs = {
          auth_verified_at: first_verified_at,
          auth_challenge_nonce: nil,
          auth_challenge_issued_at: nil
        }
        updated_attrs[:auth_metadata] = (auth_metadata || {}).merge(verified_meta) if signature_request.sent? && signed_at.nil?
        update!(updated_attrs)

        if signature_request.sent? && signed_at.nil?
          signature_request.record_audit_event!(
            event_type: "key_auth_verified",
            signer: self,
            actor_email: email,
            ip_address:,
            user_agent:,
            payload: verified_meta
          )
        end
      end

      verified_meta
    end

    def otp_expired?
      otp_sent_at.nil? || otp_sent_at < DottedLine.configuration.otp_ttl.ago
    end

    def otp_locked?
      otp_attempts >= DottedLine.configuration.otp_max_attempts
    end

    def can_sign?
      signature_request.sent? && notified? && signed_at.nil? && declined_at.nil? && signing_order == signature_request.current_signing_order
    end

    def complete_signing!(field_values: {}, consented:, signing_key: nil, key_signature_base64: nil, key_payload_json: nil, authenticator_data_base64: nil, client_data_json: nil, secondary_signing_key: nil, secondary_key_signature_base64: nil, secondary_authenticator_data_base64: nil, secondary_client_data_json: nil, ip_address: nil, user_agent: nil, programmatic_actor_email: nil, expected_package_merkle_root: nil, finalize: true)
      raise SigningError, "In-person signers must complete signing through an authenticated collector session" if in_person?
      raise SigningError, "Programmatic signers must complete signing through SignatureRequest.sign_programmatically!" if programmatic? && programmatic_actor_email.blank?
      if (secondary_signing_key.present? || secondary_key_signature_base64.present?) && signing_key.nil?
        raise SigningError, "A primary signing key is required when providing a secondary hybrid signing key"
      end

      next_notifications = []
      all_signed = false
      key_signature = nil
      secondary_key_signature = nil
      prepared_key_sig = nil
      prepared_secondary_sig = nil

      if signing_key
        prepared_key_sig, prepared_secondary_sig = KeySignature.prepare_hybrid_pair!(
          primary_key: signing_key,
          primary_signature_base64: key_signature_base64,
          payload_json: key_payload_json,
          expected_owner_email: email,
          primary_authenticator_data_base64: authenticator_data_base64,
          primary_client_data_json: client_data_json,
          secondary_key: secondary_signing_key,
          secondary_signature_base64: secondary_key_signature_base64,
          secondary_authenticator_data_base64: secondary_authenticator_data_base64,
          secondary_client_data_json: secondary_client_data_json
        )
      end

      signature_request.with_lock do
        reload
        raise SigningError, "Signer is not eligible to sign this signature request" unless can_sign?
        raise SigningError, "Verification code is required before signing" if otp_required?
        raise SigningError, "Cryptographic key authentication is required before signing" if key_auth_required?
        raise SigningError, "Electronic signature consent is required" unless ActiveModel::Type::Boolean.new.cast(consented)
        verify_expected_package_merkle_root!(expected_package_merkle_root)

        now = Time.current.utc
        signer_fields, fields_sha256 = persist_field_values!(field_values, now:)

        if signing_key
          hybrid_group = prepared_secondary_sig ? SecureRandom.uuid : nil
          KeySignature.lock_keys!(signing_key, secondary_signing_key)
          key_signature = record_key_signature!(
            signing_key:,
            expected_owner_email: email,
            key_role: "signer",
            prepared: prepared_key_sig,
            fields_sha256:,
            signed_at: now,
            hybrid_group:,
            lock_key: false,
            ip_address:,
            user_agent:
          )
          if prepared_secondary_sig
            secondary_key_signature = record_key_signature!(
              signing_key: secondary_signing_key,
              expected_owner_email: email,
              key_role: "signer",
              prepared: prepared_secondary_sig,
              fields_sha256:,
              signed_at: now,
              hybrid_group:,
              lock_key: false,
              ip_address:,
              user_agent:
            )
          end
        end

        updated_meta = auth_metadata || {}
        if programmatic?
          updated_meta = updated_meta.merge(
            "auth_mode" => "programmatic",
            "programmatic" => true,
            "initiated_by_email" => programmatic_actor_email.to_s.strip.downcase
          )
        end

        update!(consented_at: now, signed_at: now, status: "signed", auth_metadata: updated_meta)

        signature_request.record_audit_event!(
          event_type: "signer_consented",
          signer: self,
          actor_email: email,
          ip_address:,
          user_agent:,
          payload: { consented_at: now.iso8601(6), programmatic: (true if programmatic?) }.compact
        )

        signed_payload = {
          role:,
          signing_order:,
          auth_mode:,
          programmatic: (true if programmatic?),
          initiated_by_email: (programmatic_actor_email.to_s.strip.downcase if programmatic?),
          auth_verified_at: auth_verified_at&.utc&.iso8601(6),
          auth_metadata: updated_meta.presence,
          field_ids: signer_fields.map(&:id),
          fields_sha256:,
          package_merkle_root: signature_request.current_package_merkle_root
        }.compact
        if key_signature
          signed_payload[:key_signature_id] = key_signature.id
          signed_payload[:signing_key_fingerprint_sha256] = signing_key.fingerprint_sha256
          signed_payload[:key_algorithm] = key_signature.algorithm
        end
        if secondary_key_signature
          signed_payload[:hybrid_group] = secondary_key_signature.hybrid_group
          signed_payload[:secondary_key_signature_id] = secondary_key_signature.id
          signed_payload[:secondary_signing_key_fingerprint_sha256] = secondary_signing_key.fingerprint_sha256
          signed_payload[:secondary_key_algorithm] = secondary_key_signature.algorithm
        end

        signature_request.record_audit_event!(
          event_type: "signer_signed",
          signer: self,
          actor_email: email,
          ip_address:,
          user_agent:,
          payload: signed_payload
        )

        next_notifications, all_signed = signature_request.advance_after_signer!
      end

      dispatch_post_signing_side_effects!(next_notifications:, all_signed: all_signed && finalize, key_signature:, ip_address:, user_agent:)
      self
    end

    def complete_in_person_signing!(field_values: {}, consented:, collector_key:, collector_signature_base64:, collector_payload_json:, collector_email: nil, gps: {}, authenticator_data_base64: nil, client_data_json: nil, ip_address: nil, user_agent: nil, expected_package_merkle_root: nil)
      raise SigningError, "Only in-person signers can use collector-hosted collection" unless in_person?
      raise SigningError, "An active collector signing key is required to attest in-person collection" unless collector_key

      expected_collector_email = collector_email.to_s.strip.downcase.presence || collector_key.owner_email
      normalized_gps = self.class.normalize_gps(gps)

      prepared_attestation = KeySignature.prepare!(
        signing_key: collector_key,
        expected_owner_email: expected_collector_email,
        signature_base64: collector_signature_base64,
        payload_json: collector_payload_json,
        authenticator_data_base64:,
        client_data_json:
      )

      next_notifications = []
      all_signed = false
      key_signature = nil

      signature_request.with_lock do
        reload
        raise SigningError, "Signer is not eligible to sign this signature request" unless can_sign?
        raise SigningError, "Electronic signature consent is required" unless ActiveModel::Type::Boolean.new.cast(consented)
        verify_expected_package_merkle_root!(expected_package_merkle_root)

        now = Time.current.utc
        signer_fields, fields_sha256 = persist_field_values!(field_values, now:)

        key_signature = record_collector_attestation!(
          collector_key:,
          expected_collector_email:,
          prepared: prepared_attestation,
          fields_sha256:,
          normalized_gps:,
          signed_at: now,
          ip_address:,
          user_agent:
        )

        in_person_meta = {
          "auth_mode" => auth_mode,
          "in_person" => true,
          "verified_at" => now.iso8601(6),
          "collector_email" => collector_key.owner_email,
          "collector_name" => collector_key.owner_name,
          "collector_key_id" => collector_key.id,
          "collector_key_label" => collector_key.label,
          "collector_key_fingerprint_sha256" => collector_key.fingerprint_sha256,
          "collector_key_signature_id" => key_signature.id,
          "gps" => normalized_gps
        }

        update!(
          consented_at: now,
          signed_at: now,
          auth_verified_at: now,
          auth_metadata: (auth_metadata || {}).merge(in_person_meta),
          status: "signed"
        )

        signature_request.record_audit_event!(
          event_type: "signer_consented",
          signer: self,
          actor_email: email,
          ip_address:,
          user_agent:,
          payload: { consented_at: now.iso8601(6), in_person: true }
        )

        signature_request.record_audit_event!(
          event_type: "in_person_collected",
          signer: self,
          actor_email: collector_key.owner_email,
          ip_address:,
          user_agent:,
          payload: {
            collector_email: collector_key.owner_email,
            collector_name: collector_key.owner_name,
            collector_key_id: collector_key.id,
            collector_key_fingerprint_sha256: collector_key.fingerprint_sha256,
            collector_key_signature_id: key_signature.id,
            gps: normalized_gps
          }
        )

        signature_request.record_audit_event!(
          event_type: "signer_signed",
          signer: self,
          actor_email: email,
          ip_address:,
          user_agent:,
          payload: {
            role:,
            signing_order:,
            auth_mode:,
            auth_verified_at: now.iso8601(6),
            in_person: true,
            collector_email: collector_key.owner_email,
            collector_key_fingerprint_sha256: collector_key.fingerprint_sha256,
            collector_key_signature_id: key_signature.id,
            gps: normalized_gps,
            field_ids: signer_fields.map(&:id),
            fields_sha256:,
            package_merkle_root: signature_request.current_package_merkle_root
          }.compact
        )

        next_notifications, all_signed = signature_request.advance_after_signer!
      end

      dispatch_post_signing_side_effects!(next_notifications:, all_signed:, key_signature:, ip_address:, user_agent:)
      self
    end

    def decline!(reason:, ip_address: nil, user_agent: nil)
      signature_request.with_lock do
        reload
        raise SigningError, "Signer cannot decline this signature request" unless can_sign?
        raise SigningError, "Verification code is required before declining" if otp_required?
        raise SigningError, "Cryptographic key authentication is required before declining" if key_auth_required?

        now = Time.current.utc
        update!(status: "declined", declined_at: now, decline_reason: reason.to_s.strip.presence)
        signature_request.update!(status: "declined", declined_at: now)
        signature_request.record_audit_event!(
          event_type: "signer_declined",
          signer: self,
          actor_email: email,
          ip_address:,
          user_agent:,
          payload: { reason: decline_reason }
        )
      end

      DottedLine.instrument(
        "signature_request.declined",
        signature_request_id: signature_request.id,
        signer_id: id,
        signer_email: email,
        reason: decline_reason,
        declined_at:
      )

      self
    end

    private

    def persist_field_values!(field_values, now:)
      normalized_values = (field_values || {}).stringify_keys
      signer_fields = fields.to_a
      signer_fields.each do |field|
        submitted = normalized_values[field.id.to_s]
        next unless submitted.is_a?(Hash)

        attrs = submitted.stringify_keys
        field.value = attrs["value"] if attrs.key?("value")
        field.signature_data = attrs["signature_data"] if attrs.key?("signature_data")
        field.filled_at = now if field.filled?
        field.save!
      end

      missing = signer_fields.select { |f| f.required? && !f.filled? }
      if missing.any?
        raise SigningError, "Please complete all required fields: #{missing.map(&:display_label).join(', ')}"
      end

      fields_sha256 = self.class.compute_fields_sha256(signer_fields)
      [ signer_fields, fields_sha256 ]
    rescue ActiveRecord::RecordInvalid => e
      raise SigningError, e.record.errors.full_messages.to_sentence
    end

    def verify_expected_package_merkle_root!(expected_root)
      return if expected_root.blank?
      return if expected_root.to_s == signature_request.current_package_merkle_root.to_s

      raise SigningError, "Package evidence changed while this page was open. Please review the updated evidence and submit again."
    end

    def dispatch_post_signing_side_effects!(next_notifications:, all_signed:, key_signature:, ip_address:, user_agent:)
      DottedLine.instrument(
        "signer.signed",
        signature_request_id: signature_request.id,
        signer_id: id,
        signer_email: email,
        signed_at:,
        key_signature_id: key_signature&.id
      )

      next_notifications.each do |next_signer, raw_token|
        next if next_signer.in_person? || next_signer.programmatic?

        SignerMailer.invitation(next_signer, raw_token).deliver_now
      end

      signature_request.finalize_completion!(ip_address:, user_agent:) if all_signed
    end

    def decode_strict_base64!(value, message)
      Base64.strict_decode64(value.to_s)
    rescue ArgumentError
      raise SigningError, message
    end

    def with_delivery_errors
      yield
    rescue StandardError
      raise DeliveryError, "Verification code could not be delivered"
    end

    def normalize_sms_delivery_result(result)
      return {} unless result.is_a?(Hash)

      hash = result.stringify_keys
      {
        "delivery_id" => hash["delivery_id"].to_s.presence,
        "provider" => hash["provider"].to_s.presence
      }.compact
    end

    def record_key_signature!(signing_key:, expected_owner_email:, key_role:, prepared:, fields_sha256:, signed_at:, ip_address:, user_agent:, hybrid_group: nil, lock_key: true)
      parsed_payload = parse_json_payload!(prepared[:payload_json])
      expected_merkle = signature_request.current_package_merkle_root.to_s

      valid_binding = parsed_payload.is_a?(Hash) &&
        parsed_payload["signature_request_id"] == signature_request_id &&
        parsed_payload["original_sha256"].to_s == signature_request.original_sha256.to_s &&
        parsed_payload["package_merkle_root"].to_s == expected_merkle &&
        parsed_payload["signer_id"] == id &&
        parsed_payload["signer_email"].to_s.strip.downcase == email &&
        parsed_payload["consented"] == true &&
        parsed_payload["fields_sha256"].to_s == fields_sha256

      raise SigningError, "Cryptographic signature payload does not match this signing request" unless valid_binding

      KeySignature.record!(
        signature_request:,
        signer: self,
        signing_key:,
        expected_owner_email:,
        role: key_role,
        hybrid_group:,
        lock_key:,
        prepared:,
        signed_at:,
        actor_email: email,
        ip_address:,
        user_agent:
      )
    end

    def record_collector_attestation!(collector_key:, expected_collector_email:, prepared:, fields_sha256:, normalized_gps:, signed_at:, ip_address:, user_agent:)
      parsed_payload = parse_json_payload!(prepared[:payload_json])
      expected_merkle = signature_request.current_package_merkle_root.to_s

      valid_binding = parsed_payload.is_a?(Hash) &&
        parsed_payload["purpose"] == "collector_attestation" &&
        parsed_payload["signature_request_id"] == signature_request_id &&
        parsed_payload["original_sha256"].to_s == signature_request.original_sha256.to_s &&
        parsed_payload["package_merkle_root"].to_s == expected_merkle &&
        parsed_payload["signer_id"] == id &&
        parsed_payload["signer_email"].to_s.strip.downcase == email &&
        parsed_payload["consented"] == true &&
        parsed_payload["fields_sha256"].to_s == fields_sha256 &&
        parsed_payload["collector_email"].to_s.strip.downcase == collector_key.owner_email &&
        self.class.normalize_gps(parsed_payload["gps"]) == normalized_gps

      raise SigningError, "Collector attestation payload does not match this in-person collection" unless valid_binding

      KeySignature.record!(
        signature_request:,
        signer: self,
        signing_key: collector_key,
        expected_owner_email: expected_collector_email,
        role: "collector_attestation",
        prepared:,
        signed_at:,
        actor_email: collector_key.owner_email,
        ip_address:,
        user_agent:
      )
    end

    def parse_json_payload!(raw_json)
      JSON.parse(raw_json.to_s)
    rescue JSON::ParserError
      raise SigningError, "Invalid cryptographic signature payload"
    end

    def record_otp_event(event_type, ip_address:, user_agent:, extra_payload: nil)
      return unless signature_request.sent? && signed_at.nil?

      payload = { auth_mode: }.merge(extra_payload || {})
      signature_request.record_audit_event!(
        event_type:,
        signer: self,
        actor_email: email,
        ip_address:,
        user_agent:,
        payload:
      )
    end

    def sms_adapter_must_be_configured
      return if DottedLine.configuration.sms_adapter.present?

      errors.add(:auth_mode, "requires DottedLine.configuration.sms_adapter to be configured for SMS OTP")
    end

    def otp_digest(code)
      Digest::SHA256.hexdigest("#{id}:#{code}")
    end
  end
end
