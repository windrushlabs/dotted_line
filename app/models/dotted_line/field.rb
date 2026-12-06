module DottedLine
  class Field < ApplicationRecord
    belongs_to :signature_request, class_name: "DottedLine::SignatureRequest", optional: true
    belongs_to :template, class_name: "DottedLine::Template", optional: true
    belongs_to :signer, class_name: "DottedLine::Signer", optional: true

    enum :field_type, %w[ signature initials text date checkbox ].index_by(&:itself)

    validates :field_type, presence: true
    validates :page, numericality: { only_integer: true, greater_than: 0 }
    validates :x, :y, numericality: { greater_than_or_equal_to: 0.0, less_than_or_equal_to: 1.0 }
    validates :width, :height, numericality: { greater_than: 0.0, less_than_or_equal_to: 1.0 }
    validate :must_belong_to_signature_request_or_template
    validate :within_normalized_bounds
    validate :signer_must_belong_to_same_signature_request
    validate :signature_data_must_be_valid_png

    def filled?
      case field_type
      when "signature", "initials"
        signature_data.present? || value.present?
      when "checkbox"
        required? ? value == "true" : value.in?(%w[true false])
      else
        value.present?
      end
    end

    def pdf_rect(media_box:, rotation: 0)
      PdfGeometry.field_rect(field: self, media_box:, rotation:)
    end

    def display_label
      label.presence || field_type.titleize
    end

    private

    def must_belong_to_signature_request_or_template
      if signature_request_id.present? && template_id.present?
        errors.add(:base, "Field cannot belong to both a signature request and a template")
      elsif signature_request_id.blank? && template_id.blank?
        errors.add(:base, "Field must belong to either a signature request or a template")
      end
    end

    def within_normalized_bounds
      return if x.nil? || y.nil? || width.nil? || height.nil?

      errors.add(:width, "extends beyond page width") if x + width > 1.0001
      errors.add(:height, "extends beyond page height") if y + height > 1.0001
    end

    def signer_must_belong_to_same_signature_request
      return if signer.nil? || signature_request_id.blank?
      return if signer.signature_request_id == signature_request_id

      errors.add(:signer, "must belong to the same signature request")
    end

    def signature_data_must_be_valid_png
      SavedSignature.validate_png_data_url(self, :signature_data, signature_data)
    end
  end
end
