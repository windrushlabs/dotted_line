module DottedLine
  class PdfGeometry
    Rect = Data.define(:origin_x, :origin_y, :width, :height, :rotation, :page_width, :page_height)

    def self.normalize_rotation(degrees)
      (degrees.to_i % 360 + 360) % 360
    end

    def self.field_rect(field:, media_box:, rotation: 0)
      llx, lly, urx, ury = media_box.map(&:to_f)
      page_w = urx - llx
      page_h = ury - lly
      rot = normalize_rotation(rotation)

      x = field.x.to_f
      y = field.y.to_f
      w = field.width.to_f
      h = field.height.to_f

      case rot
      when 0
        Rect.new(
          origin_x: llx + x * page_w,
          origin_y: ury - (y + h) * page_h,
          width: w * page_w,
          height: h * page_h,
          rotation: 0,
          page_width: page_w,
          page_height: page_h
        )
      when 90
        Rect.new(
          origin_x: llx + (y + h) * page_w,
          origin_y: lly + x * page_h,
          width: w * page_h,
          height: h * page_w,
          rotation: 90,
          page_width: page_w,
          page_height: page_h
        )
      when 180
        Rect.new(
          origin_x: urx - x * page_w,
          origin_y: lly + (y + h) * page_h,
          width: w * page_w,
          height: h * page_h,
          rotation: 180,
          page_width: page_w,
          page_height: page_h
        )
      when 270
        Rect.new(
          origin_x: urx - (y + h) * page_w,
          origin_y: ury - x * page_h,
          width: w * page_h,
          height: h * page_w,
          rotation: 270,
          page_width: page_w,
          page_height: page_h
        )
      else
        raise ArgumentError, "Unsupported PDF page rotation: #{rotation}"
      end
    end
  end
end
