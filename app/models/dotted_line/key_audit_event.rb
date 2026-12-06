require "digest"
require "json"

module DottedLine
  class KeyAuditEvent < ApplicationRecord
    GENESIS_HASH = ("0" * 64).freeze

    belongs_to :signing_key, class_name: "DottedLine::SigningKey"

    enum :event_type, %w[
      key_registered
      key_rotated
      key_revoked
      key_used
    ].index_by(&:itself)

    validates :sequence_number, presence: true, numericality: { only_integer: true, greater_than: 0 }
    validates :event_type, :occurred_at, :key_fingerprint_sha256, :previous_event_hash, :event_hash, presence: true

    before_validation :assign_timestamps_and_hash, on: :create
    before_update :prevent_mutation
    before_destroy :prevent_mutation

    def canonical_payload_json
      AuditEvent.canonical_json(payload || {})
    end

    def compute_event_hash
      canonical_input = AuditEvent.canonical_json([
        previous_event_hash.to_s,
        signing_key_id.to_s,
        sequence_number.to_s,
        event_type.to_s,
        occurred_at.utc.iso8601(6),
        actor_email.to_s,
        ip_address.to_s,
        user_agent.to_s,
        key_fingerprint_sha256.to_s,
        canonical_payload_json
      ])

      Digest::SHA256.hexdigest(canonical_input)
    end

    def valid_hash?
      event_hash.present? && ActiveSupport::SecurityUtils.secure_compare(event_hash, compute_event_hash)
    end

    private

    def assign_timestamps_and_hash
      self.occurred_at ||= Time.current.floor(6)
      self.payload = {} if payload.nil?
      self.previous_event_hash ||= GENESIS_HASH
      self.event_hash = compute_event_hash if signing_key_id.present? && sequence_number.present? && event_type.present?
    end

    def prevent_mutation
      raise ActiveRecord::ReadOnlyRecord, "DottedLine::KeyAuditEvent records are append-only"
    end
  end
end
