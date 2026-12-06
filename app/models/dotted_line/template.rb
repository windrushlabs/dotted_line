module DottedLine
  class Template < ApplicationRecord
    has_one_attached :pdf

    has_many :fields, -> { order(:page, :y, :x, :id) }, class_name: "DottedLine::Field", dependent: :destroy
    has_many :signature_requests, class_name: "DottedLine::SignatureRequest", dependent: :nullify

    validates :title, presence: true
    validate :pdf_must_be_pdf

    def roles
      fields.filter_map { |f| f.role.to_s.strip.presence }.uniq(&:downcase).presence || [ "Signer" ]
    end

    private

    def pdf_must_be_pdf
      return unless pdf.attached?
      return if pdf.blob.content_type == "application/pdf"

      errors.add(:pdf, "must be a PDF file")
    end
  end
end
