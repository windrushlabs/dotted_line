require "base64"
require "combine_pdf"
require "pdf/reader"
require "prawn"

module DottedLine
  module PdfStampers
    class PrawnCombinePdf
      INK_COLOR = "111827"
      MUTED_COLOR = "4B5563"
      BORDER_COLOR = "D1D5DB"
      ACCENT_COLOR = "1D4ED8"
      FONTS_DIR = DottedLine::Engine.root.join("lib/dotted_line/fonts")

      def stamp(signature_request:)
        certificate_bytes = render_audit_certificate(signature_request)
        return certificate_bytes.b unless signature_request.original_pdf.attached?

        original_bytes = signature_request.original_pdf.download
        reader = PDF::Reader.new(StringIO.new(original_bytes))
        combined = CombinePDF.parse(original_bytes)

        fields_by_page = signature_request.fields.select(&:filled?).group_by(&:page)

        fields_by_page.each do |page_number, page_fields|
          page_index = page_number - 1
          reader_page = reader.pages[page_index]
          target_page = combined.pages[page_index]
          next unless reader_page && target_page

          overlay_bytes = render_page_overlay(reader_page, page_fields)
          overlay_pdf = CombinePDF.parse(overlay_bytes)
          target_page << overlay_pdf.pages.first if overlay_pdf.pages.first
        end

        combined << CombinePDF.parse(certificate_bytes)

        combined.to_pdf.b
      end

      def render_page_overlay(reader_page, page_fields)
        media_box = page_box(reader_page)
        llx, lly, urx, ury = media_box.map(&:to_f)
        page_w = urx - llx
        page_h = ury - lly
        rotation = PdfGeometry.normalize_rotation(reader_page.attributes[:Rotate])

        Prawn::Document.new(page_size: [ page_w, page_h ], margin: 0) do |pdf|
          use_unicode_font(pdf)
          page_fields.each do |field|
            rect = field.pdf_rect(media_box:, rotation:)
            ox = rect.origin_x
            oy = rect.origin_y

            if rect.rotation.zero?
              draw_field(pdf, field, ox, oy, rect.width, rect.height)
            else
              pdf.rotate(rect.rotation, origin: [ ox, oy ]) do
                draw_field(pdf, field, ox, oy, rect.width, rect.height)
              end
            end
          end
        end.render
      end

      def render_upright_page_overlay(page_size:, box:, page_fields:)
        Prawn::Document.new(page_size:, margin: 0) do |pdf|
          use_unicode_font(pdf)
          page_fields.each do |field|
            rect = field.pdf_rect(media_box: box, rotation: 0)
            draw_field(pdf, field, rect.origin_x, rect.origin_y, rect.width, rect.height)
          end
        end.render
      end

      def render_audit_certificate(signature_request)
        app_name = DottedLine.configuration.app_name.to_s
        events = signature_request.audit_events.order(:sequence_number).to_a

        Prawn::Document.new(page_size: "LETTER", margin: 40) do |pdf|
          use_unicode_font(pdf)
          pdf.fill_color(INK_COLOR)
          pdf.text("Certificate of Completion", size: 20, style: :bold)
          pdf.fill_color(MUTED_COLOR)
          pdf.text("Issued by #{app_name}", size: 10)
          pdf.move_down(14)

          pdf.stroke_color(BORDER_COLOR)
          pdf.stroke_horizontal_rule
          pdf.move_down(12)

          pdf.fill_color(INK_COLOR)
          pdf.text("Signature Request Summary", size: 12, style: :bold)
          pdf.move_down(6)

          certificate_status = signature_request.ready_to_finalize? ? "Completed" : signature_request.status.titleize

          summary_rows = [
            [ "Title", signature_request.title ],
            [ "Signature Request ID", signature_request.id.to_s ],
            [ "Status", certificate_status ],
            [ "Sent At (UTC)", format_utc(signature_request.sent_at) ],
            [ "Certificate Generated (UTC)", format_utc(Time.current.utc) ],
            [ "Original PDF SHA-256", signature_request.original_sha256.to_s ],
            [ "Package Manifest SHA-256", signature_request.package_manifest_sha256.to_s ],
            [ "Package Merkle Root", signature_request.package_merkle_root.to_s ],
            [ "Audit Chain Head Before Sealing SHA-256", signature_request.audit_chain_head_sha256.to_s ],
            [ "Audit Chain Integrity", signature_request.verify_audit_chain ? "Verified" : "Verification Failed" ]
          ]

          summary_rows.each do |label, val|
            pdf.formatted_text(
              [
                { text: "#{label}: ", styles: [ :bold ], size: 9, color: MUTED_COLOR },
                { text: val.presence || "-", size: 9, color: INK_COLOR }
              ]
            )
            pdf.move_down(3)
          end

          if signature_request.signers.any?
            pdf.move_down(12)
            pdf.text("Signers", size: 12, style: :bold)
            pdf.move_down(6)

            signature_request.signers.each do |signer|
              pdf.formatted_text(
                [
                  { text: "#{signer.name} ", styles: [ :bold ], size: 9 },
                  { text: "(#{signer.email}) — #{signer.role}, Order #{signer.signing_order}, Auth: #{signer.auth_mode.titleize}", size: 9, color: MUTED_COLOR }
                ]
              )
              detail_parts = [
                "Consented: #{format_utc(signer.consented_at)}",
                "Signed: #{format_utc(signer.signed_at)}"
              ]
              detail_parts << "Auth Verified: #{format_utc(signer.auth_verified_at)}" if signer.auth_verified_at.present?
              pdf.text(detail_parts.join("  |  "), size: 8.5, color: MUTED_COLOR)

              meta = signer.auth_metadata || {}
              if meta["sms_delivery"].is_a?(Hash) && meta["sms_delivery"]["delivery_id"].present?
                pdf.text(
                  "SMS Delivery ID: #{meta['sms_delivery']['delivery_id']}  |  Phone Ending: #{meta['phone_last4'].presence || '-'}",
                  size: 8,
                  color: MUTED_COLOR
                )
              end
              if signer.key? && meta["signing_key_fingerprint_sha256"].present?
                pdf.text(
                  "Key Auth Fingerprint: #{meta['signing_key_fingerprint_sha256'][0, 24]}...  |  Algorithm: #{meta['key_algorithm']}",
                  size: 8,
                  color: MUTED_COLOR
                )
              end
              if signer.programmatic? && meta["initiated_by_email"].present?
                pdf.text(
                  "Programmatic Signing — Initiated by: #{meta['initiated_by_email']}",
                  size: 8,
                  color: MUTED_COLOR
                )
              end
              if signer.in_person? && meta["collector_email"].present?
                gps = meta["gps"] || {}
                gps_summary = if gps["status"] == "captured"
                  "GPS: #{gps['latitude']}, #{gps['longitude']} (±#{gps['accuracy_meters'] || '?'}m at #{gps['captured_at']})"
                else
                  "GPS: #{gps['status'].to_s.titleize}#{gps['reason'].present? ? " (#{gps['reason']})" : ''}"
                end
                pdf.text(
                  "In-Person Collector: #{meta['collector_name']} (#{meta['collector_email']})  |  Key: #{meta['collector_key_fingerprint_sha256'].to_s[0, 20]}...",
                  size: 8,
                  color: MUTED_COLOR
                )
                pdf.text(gps_summary, size: 8, color: MUTED_COLOR)
              end
              pdf.move_down(5)
            end
          elsif (collector_event = events.find { |e| e.event_type == "package_sealed_by_collector" })
            payload = collector_event.payload || {}
            pdf.move_down(12)
            pdf.text("Collector-Key-Only Sealing", size: 12, style: :bold)
            pdf.move_down(6)
            pdf.text(
              "Collector: #{payload['collector_name']} (#{payload['collector_email']})  |  Key: #{payload['collector_key_fingerprint_sha256'].to_s[0, 20]}...",
              size: 8.5,
              color: MUTED_COLOR
            )
          end

          key_signatures = signature_request.key_signatures.includes(:signing_key, :signer).to_a
          if key_signatures.any?
            pdf.move_down(10)
            pdf.text("Cryptographic Key Signatures", size: 12, style: :bold)
            pdf.move_down(6)

            key_signatures.each do |ks|
              result = ks.verification_result
              details = [
                "Fingerprint: #{ks.signing_key.fingerprint_sha256[0, 24]}...",
                "Signed: #{format_utc(ks.signed_at)}",
                "Status: #{result.status.to_s.titleize}"
              ]
              details << "Hybrid: #{ks.hybrid_group[0, 8]}" if ks.hybrid_group.present?

              pdf.formatted_text(
                [
                  { text: "#{ks.signing_key.owner_name} ", styles: [ :bold ], size: 9 },
                  { text: "(#{ks.signing_key.owner_email}) — #{ks.role.titleize} — #{ks.signing_key.label} [#{ks.algorithm}]", size: 9, color: MUTED_COLOR }
                ]
              )
              pdf.text(
                details.join("  |  "),
                size: 8.5,
                color: MUTED_COLOR
              )
              pdf.move_down(5)
            end
          end

          artifacts = signature_request.evidence_artifacts.order(:id).to_a
          if artifacts.any?
            pdf.move_down(10)
            pdf.text("Package Artifact Hash Manifest", size: 12, style: :bold)
            pdf.move_down(6)

            artifacts.each do |artifact|
              pdf.formatted_text(
                [
                  { text: "#{artifact.label} ", styles: [ :bold ], size: 9 },
                  { text: "(#{artifact.kind.titleize} — #{artifact.filename}, #{artifact.byte_size} bytes)", size: 9, color: MUTED_COLOR }
                ]
              )
              pdf.text(
                "SHA-256: #{artifact.sha256}  |  Uploaded: #{format_utc(artifact.created_at)}",
                size: 8,
                color: MUTED_COLOR
              )
              pdf.move_down(5)
            end
          end

          pdf.move_down(10)
          pdf.text("Hash-Chained Audit Trail", size: 12, style: :bold)
          pdf.move_down(6)

          events.each do |event|
            line = [
              "##{event.sequence_number}",
              format_utc(event.occurred_at),
              event.event_type.titleize,
              event.actor_email.presence || "System",
              event.ip_address.presence || "-",
              event.event_hash.to_s[0, 16]
            ].join("  |  ")

            pdf.text(line, size: 8, color: INK_COLOR)
            pdf.move_down(3)
          end
        end.render
      end

      private

      def page_box(reader_page)
        objects = reader_page.objects
        box = objects.deref_array_of_numbers(reader_page.attributes[:CropBox]) || objects.deref_array_of_numbers(reader_page.attributes[:MediaBox])
        box&.length == 4 ? box : [ 0, 0, 612, 792 ]
      end

      def draw_field(pdf, field, ox, oy, width, height)
        pdf.fill_color(INK_COLOR)
        pdf.stroke_color(INK_COLOR)

        case field.field_type
        when "signature", "initials"
          draw_signature_field(pdf, field, ox, oy, width, height)
        when "checkbox"
          draw_checkbox_field(pdf, field, ox, oy, width, height)
        else
          draw_text_field(pdf, field.value.to_s, ox, oy, width, height)
        end
      end

      def draw_signature_field(pdf, field, ox, oy, width, height)
        png_bytes = decode_png_data_url(field.signature_data)
        if png_bytes
          pdf.image(
            StringIO.new(png_bytes),
            at: [ ox, oy + height ],
            fit: [ width, height ]
          )
        elsif field.value.present?
          draw_fitted_text(pdf, field.value.to_s, ox, oy, width, height, size: [ [ height * 0.6, 8 ].max, 24 ].min)
        end
      end

      def draw_checkbox_field(pdf, field, ox, oy, width, height)
        return unless field.value == "true"

        inset = [ width, height ].min * 0.2
        pdf.line_width([ [ width, height ].min * 0.12, 1.2 ].max)
        pdf.stroke do
          pdf.move_to([ ox + inset, oy + height * 0.45 ])
          pdf.line_to([ ox + width * 0.42, oy + inset ])
          pdf.line_to([ ox + width - inset, oy + height - inset ])
        end
      end

      def draw_text_field(pdf, text, ox, oy, width, height)
        return if text.blank?

        draw_fitted_text(pdf, text, ox, oy, width, height, size: [ [ height * 0.55, 8 ].max, 14 ].min)
      end

      # Prawn raises CannotFit, instead of shrinking, when one character is wider than the box.
      def draw_fitted_text(pdf, text, ox, oy, width, height, size:)
        inner_width = [ width - 4, 1 ].max
        widest_character = text.each_char.map { |char| pdf.width_of(char, size: 1) }.max

        pdf.text_box(
          text,
          at: [ ox + 2, oy + height ],
          width: inner_width,
          height:,
          size: [ size, (inner_width - 0.001) / widest_character ].min.floor(2),
          overflow: :shrink_to_fit,
          min_font_size: 1,
          valign: :center
        )
      end

      def decode_png_data_url(data_url)
        return nil if data_url.blank?
        return nil unless data_url.start_with?("data:image/png;base64,")

        Base64.strict_decode64(data_url.delete_prefix("data:image/png;base64,"))
      rescue ArgumentError
        nil
      end

      def format_utc(time)
        time ? time.utc.strftime("%Y-%m-%d %H:%M:%S UTC") : "-"
      end

      def use_unicode_font(pdf)
        pdf.font_families.update("DejaVu Sans" => { normal: FONTS_DIR.join("DejaVuSans.ttf").to_s, bold: FONTS_DIR.join("DejaVuSans-Bold.ttf").to_s })
        pdf.font("DejaVu Sans")
      end
    end
  end
end
