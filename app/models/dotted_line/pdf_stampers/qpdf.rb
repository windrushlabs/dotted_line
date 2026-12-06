require "open3"
require "pdf/reader"
require "tmpdir"

module DottedLine
  module PdfStampers
    class Qpdf
      attr_reader :qpdf_bin

      def initialize(qpdf_bin: "qpdf")
        @qpdf_bin = qpdf_bin
      end

      def stamp(signature_request:)
        prawn_stamper = PrawnCombinePdf.new
        certificate_bytes = prawn_stamper.render_audit_certificate(signature_request)
        return certificate_bytes.b unless signature_request.original_pdf.attached?

        original_bytes = signature_request.original_pdf.download
        reader = PDF::Reader.new(StringIO.new(original_bytes))
        fields_by_page = signature_request.fields.select(&:filled?).group_by(&:page)

        Dir.mktmpdir("dotted_line_qpdf") do |dir|
          current_path = File.join(dir, "current.pdf")
          File.binwrite(current_path, original_bytes)

          fields_by_page.sort.each do |page_number, page_fields|
            reader_page = reader.pages[page_number - 1]
            next unless reader_page

            overlay_path = File.join(dir, "overlay_#{page_number}.pdf")
            next_path = File.join(dir, "stamped_#{page_number}.pdf")
            page_size, visible_box = visible_overlay_geometry(reader_page)
            File.binwrite(overlay_path, prawn_stamper.render_upright_page_overlay(page_size:, box: visible_box, page_fields:))

            run_qpdf!("--warning-exit-0", current_path, "--overlay", overlay_path, "--to=#{page_number}", "--", next_path)
            current_path = next_path
          end

          cert_path = File.join(dir, "certificate.pdf")
          final_path = File.join(dir, "final.pdf")
          File.binwrite(cert_path, certificate_bytes)

          run_qpdf!("--warning-exit-0", current_path, "--pages", current_path, cert_path, "--", final_path)
          File.binread(final_path).b
        end
      end

      private

      def visible_overlay_geometry(reader_page)
        objects = reader_page.objects
        media_box = objects.deref_array_of_numbers(reader_page.attributes[:MediaBox])
        media_box = media_box&.length == 4 ? media_box : [ 0, 0, 612, 792 ]
        crop_box = objects.deref_array_of_numbers(reader_page.attributes[:CropBox])
        crop_box = crop_box&.length == 4 ? crop_box : media_box
        trim_box = objects.deref_array_of_numbers(reader_page.attributes[:TrimBox])
        target_box = trim_box&.length == 4 ? trim_box : crop_box

        tllx, tlly, turx, tury = target_box.map(&:to_f)
        cllx, clly, curx, cury = crop_box.map(&:to_f)
        tw = turx - tllx
        th = tury - tlly

        case PdfGeometry.normalize_rotation(reader_page.attributes[:Rotate])
        when 90
          [ [ th, tw ], [ clly - tlly, turx - curx, cury - tlly, turx - cllx ] ]
        when 180
          [ [ tw, th ], [ turx - curx, tury - cury, turx - cllx, tury - clly ] ]
        when 270
          [ [ th, tw ], [ tury - cury, cllx - tllx, tury - clly, curx - tllx ] ]
        else
          [ [ tw, th ], [ cllx - tllx, clly - tlly, curx - tllx, cury - tlly ] ]
        end
      end

      def run_qpdf!(*args)
        _stdout, stderr, status = Open3.capture3(qpdf_bin, *args)
        return if status.success?

        raise SigningError, "qpdf failed (exit #{status.exitstatus}): #{stderr.to_s.strip}"
      rescue Errno::ENOENT
        raise ConfigurationError, "qpdf binary '#{qpdf_bin}' was not found on PATH"
      end
    end
  end
end
