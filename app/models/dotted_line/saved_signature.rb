require "base64"
require "prawn"
require "zlib"

module DottedLine
  class SavedSignature < ApplicationRecord
    PNG_MAGIC_BYTES = "\x89PNG\r\n\x1A\n".b.freeze
    MAX_PNG_BYTES = 512 * 1024
    MAX_PNG_DIMENSION = 4096
    MAX_PNG_PIXELS = 4_000_000
    PNG_COLOR_SPECS = {
      0 => { channels: 1, bits: [ 1, 2, 4, 8, 16 ] },
      2 => { channels: 3, bits: [ 8, 16 ] },
      3 => { channels: 1, bits: [ 1, 2, 4, 8 ] },
      4 => { channels: 2, bits: [ 8, 16 ] },
      6 => { channels: 4, bits: [ 8, 16 ] }
    }.freeze

    enum :kind, %w[ signature initials ].index_by(&:itself)

    normalizes :owner_email, with: ->(value) { value.to_s.strip.downcase }

    validates :owner_email, presence: true, format: { with: URI::MailTo::EMAIL_REGEXP }
    validates :label, :kind, presence: true
    validate :signature_content_present
    validate :signature_data_must_be_png_data_url

    def self.validate_png_data_url(record, attribute, value)
      return if value.blank?

      unless value.is_a?(String) && value.start_with?("data:image/png;base64,")
        record.errors.add(attribute, "must be a PNG data URL")
        return
      end

      raw = Base64.strict_decode64(value.delete_prefix("data:image/png;base64,"))
      unless raw.bytesize <= MAX_PNG_BYTES && raw.start_with?(PNG_MAGIC_BYTES)
        record.errors.add(attribute, "must be a valid PNG image under 512 KB")
        return
      end

      expected_bytes = preflight_png_bytes(raw, record, attribute)
      return unless expected_bytes

      png = Prawn::Images::PNG.new(raw)
      unless png.img_data.present? && png.img_data.bytesize == expected_bytes
        record.errors.add(attribute, "must be a decodable PNG image")
      end
    rescue ArgumentError, Prawn::Errors::UnsupportedImageType, NoMethodError, RangeError, TypeError, Zlib::Error
      record.errors.add(attribute, "must be a valid decodable PNG image")
    end

    def self.preflight_png_bytes(raw, record, attribute)
      offset = PNG_MAGIC_BYTES.bytesize
      size = raw.bytesize
      if offset + 25 > size
        record.errors.add(attribute, "must be a valid decodable PNG image")
        return nil
      end

      ihdr_len, ihdr_type = raw.byteslice(offset, 8).unpack("Na4")
      unless ihdr_len == 13 && ihdr_type == "IHDR"
        record.errors.add(attribute, "must be a valid decodable PNG image")
        return nil
      end

      width, height, bits, color_type, compression, filter, interlace = raw.byteslice(offset + 8, 13).unpack("NNCCCCC")
      if interlace != 0
        record.errors.add(attribute, "must be a non-interlaced PNG image")
        return nil
      end

      unless width.between?(1, MAX_PNG_DIMENSION) && height.between?(1, MAX_PNG_DIMENSION) && (width * height) <= MAX_PNG_PIXELS
        record.errors.add(attribute, "exceeds maximum PNG dimensions")
        return nil
      end

      spec = PNG_COLOR_SPECS[color_type]
      unless spec && spec[:bits].include?(bits) && compression.zero? && filter.zero?
        record.errors.add(attribute, "must be a valid decodable PNG image")
        return nil
      end

      expected_bytes = height * (1 + ((width * bits * spec[:channels]) + 7) / 8)
      return nil unless verify_bounded_idat_inflate(raw, offset + 12 + ihdr_len, color_type, expected_bytes, record, attribute)

      expected_bytes
    end
    private_class_method :preflight_png_bytes

    def self.verify_bounded_idat_inflate(raw, start_offset, color_type, expected_bytes, record, attribute)
      offset = start_offset
      size = raw.bytesize
      inflater = Zlib::Inflate.new
      inflated_bytes = 0
      saw_idat = false
      saw_iend = false

      begin
        while offset + 12 <= size
          chunk_len, chunk_type = raw.byteslice(offset, 8).unpack("Na4")
          chunk_end = offset + 12 + chunk_len
          break if chunk_end > size

          if chunk_type == "IHDR" || (chunk_type == "tRNS" && ![ 0, 2, 3 ].include?(color_type))
            record.errors.add(attribute, "must be a valid decodable PNG image")
            return false
          elsif chunk_type == "IDAT"
            saw_idat = true
            unless inflater.finished?
              chunk_data = raw.byteslice(offset + 8, chunk_len)
              inflater.inflate(chunk_data) do |piece|
                inflated_bytes += piece.bytesize
                if inflated_bytes > expected_bytes
                  record.errors.add(attribute, "must be a decodable PNG image")
                  return false
                end
              end
            end
          elsif chunk_type == "IEND"
            saw_iend = true
            break
          end

          offset = chunk_end
        end

        unless saw_idat && saw_iend
          record.errors.add(attribute, "must be a valid decodable PNG image")
          return false
        end

        unless inflater.finished?
          remainder = inflater.finish
          inflated_bytes += remainder.bytesize if remainder
        end
      ensure
        inflater.close
      end

      unless inflated_bytes == expected_bytes
        record.errors.add(attribute, "must be a decodable PNG image")
        return false
      end

      true
    end
    private_class_method :verify_bounded_idat_inflate

    private

    def signature_content_present
      return if signature_data.present? || text_value.present?

      errors.add(:base, "Provide either a drawn/photo signature or typed signature text")
    end

    def signature_data_must_be_png_data_url
      self.class.validate_png_data_url(self, :signature_data, signature_data)
    end
  end
end
