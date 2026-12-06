require "digest"

module DottedLine
  class EvidenceArtifact < ApplicationRecord
    belongs_to :signature_request, class_name: "DottedLine::SignatureRequest"

    has_one_attached :file

    enum :kind, %w[ photo supporting_pdf inspection_report document other ].index_by(&:itself)

    normalizes :uploaded_by_email, with: ->(value) { value.to_s.strip.downcase.presence }

    attr_accessor :removed_by_email

    before_validation :populate_file_metadata, on: :create
    before_save :lock_and_verify_evidence_mutable
    before_destroy :lock_and_verify_evidence_removable
    after_create :record_sent_evidence_added
    after_destroy :record_sent_evidence_removed

    validates :label, :kind, :filename, :content_type, :sha256, presence: true
    validates :byte_size, presence: true, numericality: { only_integer: true, greater_than_or_equal_to: 0 }
    validate :file_must_be_attached
    validate :file_cannot_be_replaced, on: :update
    validate :signature_request_must_be_mutable

    def manifest_entry
      {
        "id" => id,
        "kind" => kind,
        "label" => label,
        "filename" => filename,
        "content_type" => content_type,
        "byte_size" => byte_size,
        "sha256" => sha256,
        "uploaded_at" => created_at&.utc&.iso8601(6),
        "uploaded_by_email" => uploaded_by_email,
        "notes" => notes.presence
      }.compact
    end

    private

    def populate_file_metadata
      return unless file.attached?

      bytes = read_attached_file_bytes
      return unless bytes

      self.filename = file.filename.to_s if filename.blank?
      self.content_type = file.blob.content_type.presence || "application/octet-stream" if content_type.blank?
      self.byte_size = bytes.bytesize
      self.sha256 = Digest::SHA256.hexdigest(bytes)
      self.label = File.basename(filename, File.extname(filename)) if label.blank?
    end

    def read_attached_file_bytes
      attachable = attachment_changes["file"]&.attachable
      if attachable.is_a?(Hash)
        io = attachable[:io] || attachable["io"]
        return read_and_rewind(io) if io
      elsif attachable.respond_to?(:tempfile) && attachable.tempfile
        return File.binread(attachable.tempfile.path)
      elsif attachable.respond_to?(:read)
        return read_and_rewind(attachable)
      end

      file.download if file.blob&.persisted?
    end

    def read_and_rewind(io)
      pos = io.respond_to?(:pos) ? io.pos : nil
      data = io.read
      io.respond_to?(:rewind) ? io.rewind : (io.pos = pos if pos)
      data
    end

    def file_must_be_attached
      errors.add(:file, "must be attached") unless file.attached?
    end

    def file_cannot_be_replaced
      return unless attachment_changes["file"].present?

      errors.add(:file, "cannot be replaced after upload; remove and attach a new artifact instead")
    end

    def signature_request_must_be_mutable
      return if signature_request&.evidence_mutable?

      errors.add(:base, "Evidence artifacts cannot be modified after signing has begun")
    end

    def lock_and_verify_evidence_mutable
      return unless signature_request

      signature_request.lock!
      return if signature_request.evidence_mutable?

      errors.add(:base, "Evidence artifacts cannot be modified after signing has begun")
      throw(:abort)
    end

    def lock_and_verify_evidence_removable
      return unless signature_request

      signature_request.lock!
      unless signature_request.evidence_mutable?
        errors.add(:base, "Evidence artifacts cannot be removed after signing has begun")
        throw(:abort)
      end

      throw(:abort) unless self.class.exists?(id)
    end

    def record_sent_evidence_added
      return unless signature_request&.sent? && signature_request.evidence_mutable?

      merkle_root = signature_request.refresh_package_manifest!
      signature_request.record_audit_event!(
        event_type: "evidence_artifact_added",
        actor_email: uploaded_by_email,
        payload: {
          artifact_id: id,
          label:,
          kind:,
          filename:,
          sha256:,
          package_merkle_root: merkle_root
        }.compact
      )
    end

    def record_sent_evidence_removed
      return unless signature_request&.sent? && signature_request.evidence_mutable?

      merkle_root = signature_request.refresh_package_manifest!
      signature_request.record_audit_event!(
        event_type: "evidence_artifact_removed",
        actor_email: removed_by_email.to_s.strip.downcase.presence,
        payload: {
          artifact_id: id,
          label:,
          kind:,
          filename:,
          sha256:,
          package_merkle_root: merkle_root
        }.compact
      )
    end
  end
end
