require "base64"
require "digest"
require "securerandom"

module DottedLine
  class KeySignature < ApplicationRecord
    VerificationResult = Data.define(:status, :valid_signature, :corroborated_timestamp, :message) do
      def valid?
        %i[valid valid_before_revocation valid_historical].include?(status)
      end
    end

    belongs_to :signature_request, class_name: "DottedLine::SignatureRequest"
    belongs_to :signer, class_name: "DottedLine::Signer", optional: true
    belongs_to :signing_key, class_name: "DottedLine::SigningKey"

    enum :role, %w[ signer collector_attestation archive_reseal ].index_by(&:itself)

    validates :algorithm, :payload_json, :payload_sha256, :signature_base64, :signature_sha256, :signed_at, presence: true

    def self.lock_keys!(*keys)
      keys.compact.uniq(&:id).sort_by(&:id).each(&:lock!)
    end

    def self.prepare_hybrid_pair!(primary_key:, primary_signature_base64:, payload_json:, expected_owner_email:, primary_authenticator_data_base64: nil, primary_client_data_json: nil, secondary_key: nil, secondary_signature_base64: nil, secondary_authenticator_data_base64: nil, secondary_client_data_json: nil)
      primary_prepared = prepare!(
        signing_key: primary_key,
        expected_owner_email:,
        signature_base64: primary_signature_base64,
        payload_json:,
        authenticator_data_base64: primary_authenticator_data_base64,
        client_data_json: primary_client_data_json
      )

      return [ primary_prepared, nil ] if secondary_key.nil? && secondary_signature_base64.blank?
      raise SigningError, "Both a secondary signing key and secondary signature are required for hybrid signing" if secondary_key.nil? || secondary_signature_base64.blank?
      raise SigningError, "Hybrid signing requires two distinct signing keys" if primary_key.id == secondary_key.id
      if primary_key.post_quantum? == secondary_key.post_quantum?
        raise SigningError, "Hybrid signing requires one classical key and one post-quantum key"
      end

      secondary_prepared = prepare!(
        signing_key: secondary_key,
        expected_owner_email:,
        signature_base64: secondary_signature_base64,
        payload_json:,
        authenticator_data_base64: secondary_authenticator_data_base64,
        client_data_json: secondary_client_data_json
      )

      [ primary_prepared, secondary_prepared ]
    end

    def self.prepare!(signing_key:, expected_owner_email:, signature_base64:, payload_json:, authenticator_data_base64: nil, client_data_json: nil)
      raise SigningError, "Signing key does not belong to #{expected_owner_email}" unless signing_key.owner_email == expected_owner_email
      raise SigningError, "This signing key has been revoked and cannot be used to sign" if signing_key.revoked?
      raise SigningError, "This signing key has been rotated and cannot be used to sign" if signing_key.rotated?
      if signing_key.post_quantum? && !SigningKey.post_quantum_supported?
        raise SigningError, "Post-quantum signing (#{signing_key.key_type}) requires OpenSSL 3.5+ (this host has #{OpenSSL::OPENSSL_LIBRARY_VERSION})"
      end

      normalized_sig_b64 = signature_base64.to_s.gsub(/\s+/, "")
      raise SigningError, "Cryptographic signature payload and signature are required" if payload_json.blank? || normalized_sig_b64.blank?

      signature_bytes = decode_strict_base64!(normalized_sig_b64, "Invalid base64 cryptographic signature")
      normalized_auth_b64 = authenticator_data_base64.to_s.gsub(/\s+/, "").presence
      auth_data = normalized_auth_b64 ? decode_strict_base64!(normalized_auth_b64, "Invalid base64 authenticator data") : nil

      unless signing_key.verify_signature(payload_json.to_s, signature_bytes, authenticator_data: auth_data, client_data_json:)
        raise SigningError, "Cryptographic signature verification failed"
      end

      signature_sha256 = Digest::SHA256.hexdigest(signature_bytes)
      tsa_token = nil
      if (tsa_client = DottedLine.configuration.resolved_tsa_client)
        tsa_token = tsa_client.timestamp_digest(signature_sha256)
      end

      {
        payload_json: payload_json.to_s,
        payload_sha256: Digest::SHA256.hexdigest(payload_json.to_s),
        signature_base64: normalized_sig_b64,
        signature_bytes:,
        signature_sha256:,
        authenticator_data_base64: normalized_auth_b64,
        auth_data:,
        client_data_json: client_data_json.presence,
        tsa_token:
      }
    end

    def self.record!(signature_request:, signing_key:, expected_owner_email:, role:, prepared:, signed_at:, actor_email:, signer: nil, hybrid_group: nil, lock_key: true, ip_address: nil, user_agent: nil, extra_audit_payload: {})
      signing_key.lock! if lock_key
      raise SigningError, "Signing key does not belong to #{expected_owner_email}" unless signing_key.owner_email == expected_owner_email
      raise SigningError, "This signing key has been revoked and cannot be used to sign" if signing_key.revoked?
      raise SigningError, "This signing key has been rotated and cannot be used to sign" if signing_key.rotated?

      key_signature = signature_request.key_signatures.create!(
        signer:,
        signing_key:,
        role:,
        hybrid_group:,
        algorithm: signing_key.algorithm_name,
        payload_json: prepared[:payload_json],
        payload_sha256: prepared[:payload_sha256],
        signature_base64: prepared[:signature_base64],
        signature_sha256: prepared[:signature_sha256],
        authenticator_data_base64: prepared[:authenticator_data_base64],
        client_data_json: prepared[:client_data_json],
        signed_at:,
        tsa_token: prepared[:tsa_token]
      )

      signing_key.record_audit_event!(
        event_type: "key_used",
        actor_email:,
        ip_address:,
        user_agent:,
        payload: {
          signature_request_id: signature_request.id,
          signer_id: signer&.id,
          role:,
          hybrid_group:,
          key_signature_id: key_signature.id,
          payload_sha256: key_signature.payload_sha256,
          signature_sha256: key_signature.signature_sha256
        }.compact.merge(extra_audit_payload)
      )

      key_signature
    end

    def self.decode_strict_base64!(value, message)
      Base64.strict_decode64(value.to_s)
    rescue ArgumentError
      raise SigningError, message
    end

    def verify_cryptographic_signature
      return false unless payload_sha256.present? &&
        ActiveSupport::SecurityUtils.secure_compare(payload_sha256, Digest::SHA256.hexdigest(payload_json.to_s))

      signature_bytes = Base64.strict_decode64(signature_base64.to_s)
      return false unless signature_sha256.present? &&
        ActiveSupport::SecurityUtils.secure_compare(signature_sha256, Digest::SHA256.hexdigest(signature_bytes))

      auth_data = authenticator_data_base64.present? ? Base64.strict_decode64(authenticator_data_base64) : nil

      signing_key.verify_signature(
        payload_json.to_s,
        signature_bytes,
        authenticator_data: auth_data,
        client_data_json:
      )
    rescue ArgumentError
      false
    end

    def corroborated_tsa_timestamp
      return nil if tsa_token.blank? || signature_sha256.blank?

      TsaClient.extract_timestamp(tsa_token, expected_sha256: signature_sha256)
    end

    def post_quantum?
      signing_key.post_quantum?
    end

    def verification_result
      if signing_key.post_quantum? && !SigningKey.post_quantum_supported?
        return VerificationResult.new(
          status: :unsupported_algorithm,
          valid_signature: false,
          corroborated_timestamp: corroborated_tsa_timestamp,
          message: "Post-quantum verification (#{algorithm}) requires OpenSSL 3.5+ (host has #{OpenSSL::OPENSSL_LIBRARY_VERSION})"
        )
      end

      unless verify_cryptographic_signature
        return VerificationResult.new(
          status: :invalid_signature,
          valid_signature: false,
          corroborated_timestamp: nil,
          message: "Cryptographic signature verification failed"
        )
      end

      corroborated_time = corroborated_tsa_timestamp

      if signing_key.revoked?
        effective_revocation = signing_key.revoked_at
        if effective_revocation && corroborated_time && corroborated_time < effective_revocation
          VerificationResult.new(
            status: :valid_before_revocation,
            valid_signature: true,
            corroborated_timestamp: corroborated_time,
            message: "Valid at time of signing (corroborated by trusted RFC 3161 TSA before key revocation)"
          )
        elsif effective_revocation && signed_at >= effective_revocation
          VerificationResult.new(
            status: :revoked_at_signing_time,
            valid_signature: true,
            corroborated_timestamp: corroborated_time,
            message: "Signed at or after effective key revocation (#{effective_revocation.utc.iso8601})"
          )
        elsif effective_revocation && corroborated_time
          VerificationResult.new(
            status: :compromised_window_uncorroborated,
            valid_signature: true,
            corroborated_timestamp: corroborated_time,
            message: "RFC 3161 TSA timestamp arrived at or after effective revocation (#{effective_revocation.utc.iso8601}) and cannot prove signing predated compromise"
          )
        else
          VerificationResult.new(
            status: :compromised_window_uncorroborated,
            valid_signature: true,
            corroborated_timestamp: nil,
            message: "Key was later revoked (#{signing_key.revocation_reason}) and no trusted RFC 3161 TSA timestamp corroborates signing time"
          )
        end
      elsif signing_key.rotated?
        VerificationResult.new(
          status: :valid_historical,
          valid_signature: true,
          corroborated_timestamp: corroborated_time,
          message: "Valid historical signature created before key rotation"
        )
      else
        VerificationResult.new(
          status: :valid,
          valid_signature: true,
          corroborated_timestamp: corroborated_time,
          message: "Valid signature from active signing key"
        )
      end
    end
  end
end
