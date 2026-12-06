require "base64"
require "digest"
require "json"
require "openssl"

module DottedLine
  class SigningKey < ApplicationRecord
    belongs_to :owner, polymorphic: true, optional: true
    belongs_to :replaced_by_key, class_name: "DottedLine::SigningKey", optional: true

    has_many :key_audit_events, -> { order(:sequence_number) }, class_name: "DottedLine::KeyAuditEvent", dependent: :restrict_with_exception
    has_many :key_signatures, class_name: "DottedLine::KeySignature", dependent: :restrict_with_exception

    ED25519_OID = "1.3.101.112"
    ML_DSA_OIDS = {
      "ml_dsa_44" => "2.16.840.1.101.3.4.3.17",
      "ml_dsa_65" => "2.16.840.1.101.3.4.3.18",
      "ml_dsa_87" => "2.16.840.1.101.3.4.3.19"
    }.freeze
    SLH_DSA_OIDS = {
      "2.16.840.1.101.3.4.3.20" => "slh_dsa_sha2_128s",
      "2.16.840.1.101.3.4.3.21" => "slh_dsa_sha2_128f",
      "2.16.840.1.101.3.4.3.22" => "slh_dsa_sha2_192s",
      "2.16.840.1.101.3.4.3.23" => "slh_dsa_sha2_192f",
      "2.16.840.1.101.3.4.3.24" => "slh_dsa_sha2_256s",
      "2.16.840.1.101.3.4.3.25" => "slh_dsa_sha2_256f",
      "2.16.840.1.101.3.4.3.26" => "slh_dsa_shake_128s",
      "2.16.840.1.101.3.4.3.27" => "slh_dsa_shake_128f",
      "2.16.840.1.101.3.4.3.28" => "slh_dsa_shake_192s",
      "2.16.840.1.101.3.4.3.29" => "slh_dsa_shake_192f",
      "2.16.840.1.101.3.4.3.30" => "slh_dsa_shake_256s",
      "2.16.840.1.101.3.4.3.31" => "slh_dsa_shake_256f"
    }.freeze
    POST_QUANTUM_KEY_TYPES = %w[ ml_dsa_44 ml_dsa_65 ml_dsa_87 slh_dsa ].freeze

    enum :key_type, %w[ ed25519 webauthn_es256 x509_rsa x509_ecdsa ml_dsa_44 ml_dsa_65 ml_dsa_87 slh_dsa ].index_by(&:itself)
    enum :status, %w[ active rotated revoked ].index_by(&:itself)
    enum :revocation_reason, %w[ lost stolen compromised superseded other ].index_by(&:itself), prefix: :revoked_for

    normalizes :owner_email, with: ->(value) { value.to_s.strip.downcase }
    normalizes :revoked_by_email, with: ->(value) { value.to_s.strip.downcase.presence }

    before_validation :extract_public_key_and_fingerprint

    validates :owner_email, presence: true, format: { with: URI::MailTo::EMAIL_REGEXP }
    validates :owner_name, :label, :key_type, :public_key_pem, presence: true
    validates :fingerprint_sha256, presence: true, unless: -> { post_quantum? && !self.class.post_quantum_supported? }
    validates :fingerprint_sha256, uniqueness: true
    validates :credential_id, uniqueness: true, allow_nil: true
    validate :public_key_material_must_be_valid, if: -> { new_record? || will_save_change_to_key_type? || will_save_change_to_public_key_pem? || will_save_change_to_certificate_pem? }

    def self.post_quantum_supported?
      return @post_quantum_supported unless @post_quantum_supported.nil?

      @post_quantum_supported = begin
        OpenSSL::PKey.generate_key("ML-DSA-65")
        true
      rescue OpenSSL::PKey::PKeyError
        false
      end
    end

    def self.algorithm_supported?(key_type)
      return true unless POST_QUANTUM_KEY_TYPES.include?(key_type.to_s)

      post_quantum_supported?
    end

    def self.spki_oid(pkey_or_der)
      der = pkey_or_der.is_a?(String) ? pkey_or_der : pkey_or_der.public_to_der
      OpenSSL::ASN1.decode(der).value.first.value.first.oid
    rescue OpenSSL::ASN1::ASN1Error, OpenSSL::PKey::PKeyError, NoMethodError
      nil
    end

    def self.register!(owner_email:, owner_name:, label:, key_type:, public_key_pem: nil, certificate_pem: nil, credential_id: nil, owner: nil, actor_email: nil, ip_address: nil, user_agent: nil, audit_payload: {})
      transaction do
        signing_key = create!(
          owner:,
          owner_email:,
          owner_name:,
          label:,
          key_type:,
          public_key_pem:,
          certificate_pem:,
          credential_id: credential_id.presence
        )

        signing_key.record_audit_event!(
          event_type: "key_registered",
          actor_email: actor_email.presence,
          ip_address:,
          user_agent:,
          payload: { key_type: signing_key.key_type, label: signing_key.label }.merge(audit_payload || {})
        )

        signing_key
      end
    end

    def rotate!(public_key_pem: nil, certificate_pem: nil, credential_id: nil, label: nil, key_type: nil, actor_email: nil, ip_address: nil, user_agent: nil)
      new_key = nil
      with_lock do
        reload
        raise SigningError, "Only an active signing key can be rotated" unless active?

        new_key = self.class.register!(
          owner:,
          owner_email:,
          owner_name:,
          label: label.presence || self.label,
          key_type: key_type.presence || self.key_type,
          public_key_pem:,
          certificate_pem:,
          credential_id:,
          actor_email: actor_email.presence,
          ip_address:,
          user_agent:,
          audit_payload: { rotated_from_key_id: id, rotated_from_fingerprint_sha256: fingerprint_sha256 }
        )

        update!(status: "rotated", replaced_by_key: new_key)

        record_audit_event!(
          event_type: "key_rotated",
          actor_email: actor_email.presence,
          ip_address:,
          user_agent:,
          payload: { replaced_by_key_id: new_key.id, replaced_by_fingerprint_sha256: new_key.fingerprint_sha256 }
        )
      end

      DottedLine.instrument(
        "signing_key.rotated",
        signing_key_id: id,
        replaced_by_key_id: new_key.id,
        owner_email:
      )

      new_key
    end

    def revoke!(reason:, revoked_at: nil, notes: nil, actor_email: nil, ip_address: nil, user_agent: nil)
      raise SigningError, "Select a valid revocation reason" unless self.class.revocation_reasons.key?(reason.to_s)

      effective_time = parse_effective_time(revoked_at)

      with_lock do
        reload
        raise SigningError, "Signing key is already revoked" if revoked?

        recorded_at = Time.current.utc.floor(6)
        update!(
          status: "revoked",
          revoked_at: effective_time,
          revocation_recorded_at: recorded_at,
          revocation_reason: reason.to_s,
          revocation_notes: notes.to_s.strip.presence,
          revoked_by_email: actor_email.presence
        )

        record_audit_event!(
          event_type: "key_revoked",
          actor_email: actor_email.presence,
          ip_address:,
          user_agent:,
          payload: {
            reason: revocation_reason,
            revoked_at: self.revoked_at.utc.iso8601(6),
            revocation_recorded_at: recorded_at.iso8601(6),
            notes: revocation_notes
          }.compact
        )
      end

      DottedLine.instrument(
        "signing_key.revoked",
        signing_key_id: id,
        owner_email:,
        reason: revocation_reason,
        revoked_at: self.revoked_at
      )

      self
    end

    def record_audit_event!(event_type:, actor_email: nil, ip_address: nil, user_agent: nil, payload: {})
      with_lock do
        last_event = key_audit_events.reorder(sequence_number: :desc).first
        sequence_number = last_event ? last_event.sequence_number + 1 : 1
        previous_event_hash = last_event ? last_event.event_hash : KeyAuditEvent::GENESIS_HASH

        event = key_audit_events.create!(
          sequence_number:,
          event_type:,
          actor_email:,
          ip_address:,
          user_agent:,
          key_fingerprint_sha256: fingerprint_sha256,
          payload: payload || {},
          previous_event_hash:
        )

        update!(audit_chain_head_sha256: event.event_hash)
        event
      end
    end

    def verify_audit_chain
      events = key_audit_events.order(:sequence_number).to_a
      return audit_chain_head_sha256.nil? if events.empty?

      expected_previous = KeyAuditEvent::GENESIS_HASH
      events.each_with_index do |event, index|
        return false unless event.sequence_number == index + 1
        return false unless event.previous_event_hash == expected_previous
        return false unless event.valid_hash?

        expected_previous = event.event_hash
      end

      audit_chain_head_sha256.present? && ActiveSupport::SecurityUtils.secure_compare(audit_chain_head_sha256, expected_previous)
    end

    def parsed_public_key
      return nil if public_key_pem.blank?

      OpenSSL::PKey.read(public_key_pem)
    rescue OpenSSL::PKey::PKeyError
      nil
    end

    def post_quantum?
      POST_QUANTUM_KEY_TYPES.include?(key_type)
    end

    def classical?
      !post_quantum?
    end

    def algorithm_name
      case key_type
      when "ed25519" then "ed25519"
      when "webauthn_es256" then "webauthn_es256"
      when "x509_rsa" then "rsa_sha256"
      when "x509_ecdsa" then "ecdsa_sha256"
      when "ml_dsa_44", "ml_dsa_65", "ml_dsa_87" then key_type
      when "slh_dsa" then SLH_DSA_OIDS[spki_oid_from_stored_pem] || "slh_dsa"
      end
    end

    def verify_signature(payload_bytes, signature_bytes, authenticator_data: nil, client_data_json: nil)
      pkey = parsed_public_key
      return false unless pkey && signature_bytes.present?

      case key_type
      when "ed25519", *POST_QUANTUM_KEY_TYPES
        pkey.verify(nil, signature_bytes, payload_bytes)
      when "x509_rsa", "x509_ecdsa"
        pkey.verify("SHA256", signature_bytes, payload_bytes)
      when "webauthn_es256"
        verify_webauthn_signature(pkey, payload_bytes, signature_bytes, authenticator_data:, client_data_json:)
      else
        false
      end
    rescue OpenSSL::PKey::PKeyError, JSON::ParserError, ArgumentError
      false
    end

    private

    def verify_webauthn_signature(pkey, payload_bytes, signature_bytes, authenticator_data:, client_data_json:)
      return false if authenticator_data.blank? || client_data_json.blank?
      return false if authenticator_data.bytesize < 37 || (authenticator_data.getbyte(32) & 0x01).zero?

      expected_origin = DottedLine.configuration.webauthn_origin.to_s
      expected_rp_id = DottedLine.configuration.resolved_webauthn_rp_id.to_s
      return false if expected_origin.blank? || expected_rp_id.blank?

      expected_rp_hash = Digest::SHA256.digest(expected_rp_id)
      actual_rp_hash = authenticator_data.byteslice(0, 32)
      return false unless actual_rp_hash.bytesize == 32 &&
        ActiveSupport::SecurityUtils.secure_compare(actual_rp_hash, expected_rp_hash)

      client_data = JSON.parse(client_data_json)
      return false unless client_data["type"] == "webauthn.get"

      submitted_origin = client_data["origin"].to_s
      return false unless submitted_origin.bytesize == expected_origin.bytesize &&
        ActiveSupport::SecurityUtils.secure_compare(submitted_origin, expected_origin)

      expected_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(payload_bytes), padding: false)
      submitted_challenge = client_data["challenge"].to_s
      return false unless submitted_challenge.bytesize == expected_challenge.bytesize &&
        ActiveSupport::SecurityUtils.secure_compare(submitted_challenge, expected_challenge)

      signed_bytes = authenticator_data.b + Digest::SHA256.digest(client_data_json)
      pkey.verify("SHA256", signature_bytes, signed_bytes)
    end

    def extract_public_key_and_fingerprint
      if certificate_pem.present?
        begin
          cert = OpenSSL::X509::Certificate.new(certificate_pem.strip)
          self.certificate_pem = cert.to_pem
          self.public_key_pem = cert.public_key.public_to_pem if public_key_pem.blank?
        rescue OpenSSL::X509::CertificateError
          return
        end
      end

      return if public_key_pem.blank?
      return if public_key_pem.include?("PRIVATE KEY")
      return if post_quantum? && !self.class.post_quantum_supported?

      pkey = OpenSSL::PKey.read(public_key_pem.strip)
      self.public_key_pem = pkey.public_to_pem
      self.fingerprint_sha256 = Digest::SHA256.hexdigest(pkey.public_to_der)
    rescue OpenSSL::PKey::PKeyError
      nil
    end

    def public_key_material_must_be_valid
      if public_key_pem.to_s.include?("PRIVATE KEY")
        errors.add(:public_key_pem, "must be a public key, never a private key")
        return
      end

      if post_quantum? && !self.class.post_quantum_supported?
        errors.add(:key_type, "requires OpenSSL 3.5+ with post-quantum support (this host has #{OpenSSL::OPENSSL_LIBRARY_VERSION})")
        return
      end

      if certificate_pem.present?
        begin
          cert = OpenSSL::X509::Certificate.new(certificate_pem)
          cert_pub_der = cert.public_key.public_to_der
        rescue OpenSSL::X509::CertificateError
          errors.add(:certificate_pem, "must be a valid PEM-encoded X.509 certificate")
          return
        end
      end

      return if public_key_pem.blank?

      pkey = OpenSSL::PKey.read(public_key_pem)
      if cert_pub_der && pkey.public_to_der != cert_pub_der
        errors.add(:public_key_pem, "does not match the provided X.509 certificate")
      end

      oid = self.class.spki_oid(pkey)
      case key_type
      when "ed25519"
        errors.add(:public_key_pem, "must be an Ed25519 public key") unless oid == ED25519_OID
      when "webauthn_es256"
        unless pkey.is_a?(OpenSSL::PKey::EC) && pkey.group&.curve_name == "prime256v1"
          errors.add(:public_key_pem, "must be an EC P-256 (prime256v1) public key for WebAuthn ES256")
        end
      when "x509_rsa"
        if !pkey.is_a?(OpenSSL::PKey::RSA)
          errors.add(:public_key_pem, "must be an RSA public key")
        elsif pkey.n.num_bits < 2048
          errors.add(:public_key_pem, "RSA key must be at least 2048 bits")
        end
      when "x509_ecdsa"
        errors.add(:public_key_pem, "must be an EC public key") unless pkey.is_a?(OpenSSL::PKey::EC)
      when "ml_dsa_44", "ml_dsa_65", "ml_dsa_87"
        expected_label = key_type.tr("_", "-").upcase
        errors.add(:public_key_pem, "must be an #{expected_label} public key") unless oid == ML_DSA_OIDS[key_type]
      when "slh_dsa"
        errors.add(:public_key_pem, "must be an SLH-DSA (FIPS 205) public key") unless SLH_DSA_OIDS.key?(oid)
      end
    rescue OpenSSL::PKey::PKeyError
      errors.add(:public_key_pem, "must be a valid PEM-encoded public key")
    end

    def spki_oid_from_stored_pem
      pkey = parsed_public_key
      return self.class.spki_oid(pkey) if pkey

      body = public_key_pem.to_s[/-----BEGIN PUBLIC KEY-----\s*(.*?)\s*-----END PUBLIC KEY-----/m, 1]
      return nil if body.blank?

      self.class.spki_oid(Base64.decode64(body))
    end

    def parse_effective_time(value)
      return Time.current.utc.floor(6) if value.blank?
      return value.utc.floor(6) if value.is_a?(Time) || value.is_a?(ActiveSupport::TimeWithZone)

      str = value.to_s.strip
      parsed = if str.match?(/([Zz]|[+-]\d{2}:?\d{2})\z/)
        Time.zone.parse(str)
      else
        Time.find_zone!("UTC").parse(str)
      end
      raise SigningError, "Invalid effective revocation timestamp" unless parsed

      parsed.utc.floor(6)
    rescue ArgumentError
      raise SigningError, "Invalid effective revocation timestamp"
    end
  end
end
