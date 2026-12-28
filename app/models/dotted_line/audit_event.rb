require "digest"
require "json"

module DottedLine
  class AuditEvent < ApplicationRecord
    GENESIS_HASH = ("0" * 64).freeze

    belongs_to :signature_request, class_name: "DottedLine::SignatureRequest"
    belongs_to :signer, class_name: "DottedLine::Signer", optional: true

    enum :event_type, %w[
      signature_request_created
      signature_request_sent
      signer_notified
      signer_viewed
      otp_sent
      otp_verified
      key_auth_verified
      in_person_collected
      package_sealed_by_collector
      evidence_artifact_added
      evidence_artifact_removed
      signer_consented
      signer_signed
      signer_declined
      signature_request_voided
      signature_request_sealed
      signature_request_completed
      archive_resealed
    ].index_by(&:itself)

    validates :sequence_number, presence: true, numericality: { only_integer: true, greater_than: 0 }
    validates :event_type, :occurred_at, :previous_event_hash, :event_hash, presence: true

    before_validation :assign_timestamps_and_hash, on: :create
    before_update :prevent_mutation
    before_destroy :prevent_mutation

    def self.canonical_json(obj)
      JSON.generate(deep_sort_keys(obj))
    end

    def self.deep_sort_keys(obj)
      case obj
      when Hash
        obj.keys.map(&:to_s).sort.each_with_object({}) do |key, sorted|
          value = obj.key?(key) ? obj[key] : obj[key.to_sym]
          sorted[key] = deep_sort_keys(value)
        end
      when Array
        obj.map { |item| deep_sort_keys(item) }
      else
        obj
      end
    end

    def canonical_payload_json
      self.class.canonical_json(payload || {})
    end

    def compute_event_hash
      canonical_input = self.class.canonical_json([
        previous_event_hash.to_s,
        signature_request_id.to_s,
        sequence_number.to_s,
        event_type.to_s,
        occurred_at.utc.iso8601(6),
        actor_email.to_s,
        signer_id.to_s,
        ip_address.to_s,
        user_agent.to_s,
        original_sha256.to_s,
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
      self.event_hash = compute_event_hash if signature_request_id.present? && sequence_number.present? && event_type.present?
    end

    def prevent_mutation
      raise ActiveRecord::ReadOnlyRecord, "DottedLine::AuditEvent records are append-only"
    end
  end
end
