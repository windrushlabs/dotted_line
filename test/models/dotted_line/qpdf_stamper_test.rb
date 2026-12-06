require "test_helper"
require "open3"

module DottedLine
  class QpdfStamperTest < ActiveSupport::TestCase
    test "qpdf stamper raises ConfigurationError when binary is missing" do
      request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(request, :original_pdf, text: "Missing QPDF")
      request.save!

      assert_raises(ConfigurationError) do
        PdfStampers::Qpdf.new(qpdf_bin: "nonexistent_qpdf_binary_xyz").stamp(signature_request: request)
      end
    end

    test "qpdf stamper matches PrawnCombinePdf coordinates on Acrobat-style CropBox without TrimBox, rotated pages, and TrimBox print PDFs while preserving bookmarks" do
      skip "qpdf binary not installed" unless system("which qpdf > /dev/null 2>&1")

      pdf_with_outline = Prawn::Document.new(page_size: "LETTER", info: { Title: "Preserved Bookmarks Doc" }) do |doc|
        doc.text "QPDF Selectable Original Body 424242"
        doc.outline.define { section("Section One", destination: 1) }
      end.render

      cases = [
        { rotate: 0, crop_box: [ 50, 100, 550, 700 ], trim_box: nil },
        { rotate: 90, crop_box: [ 50, 100, 550, 700 ], trim_box: nil },
        { rotate: 0, crop_box: [ 0, 0, 612, 792 ], trim_box: [ 36, 36, 576, 756 ] }
      ]

      cases.each do |spec|
        combined = CombinePDF.parse(pdf_with_outline)
        page = combined.pages.first
        page.delete(:TrimBox)
        page.delete(:BleedBox)
        page.delete(:ArtBox)
        page[:Rotate] = spec[:rotate]
        page[:CropBox] = spec[:crop_box]
        page[:TrimBox] = spec[:trim_box] if spec[:trim_box]

        request = SignatureRequest.create!(title: "QPDF Geometry Case")
        request.original_pdf.attach(io: StringIO.new(combined.to_pdf), filename: "case.pdf", content_type: "application/pdf")
        request.save!
        signer = request.signers.create!(name: "Alex", email: "alex@example.com", role: "Signer")
        request.fields.create!(
          signer:,
          field_type: "text",
          page: 1,
          x: 0.1,
          y: 0.2,
          width: 0.3,
          height: 0.05,
          value: "QPDF_STAMP_OK",
          filled_at: Time.current
        )

        qpdf_bytes = PdfStampers::Qpdf.new.stamp(signature_request: request)
        combine_bytes = PdfStampers::PrawnCombinePdf.new.stamp(signature_request: request)

        qpdf_reader = PDF::Reader.new(StringIO.new(qpdf_bytes))
        combine_reader = PDF::Reader.new(StringIO.new(combine_bytes))

        assert_equal 2, qpdf_reader.page_count
        assert_equal "Preserved Bookmarks Doc", qpdf_reader.info[:Title]
        assert qpdf_reader.objects.deref(qpdf_reader.objects[qpdf_reader.objects.trailer[:Root]][:Outlines]).present?
        assert_includes qpdf_reader.pages.first.text, "QPDF_STAMP_OK"

        qpdf_run = qpdf_reader.pages.first.runs.find { |r| r.text.include?("QPDF_STAMP_OK") }
        combine_run = combine_reader.pages.first.runs.find { |r| r.text.include?("QPDF_STAMP_OK") }
        assert qpdf_run.present? && combine_run.present?, "Missing text run for #{spec.inspect}"
        assert_in_delta combine_run.x, qpdf_run.x, 1.0, "X mismatch for #{spec.inspect}"
        assert_in_delta combine_run.y, qpdf_run.y, 1.0, "Y mismatch for #{spec.inspect}"
      end
    end
  end
end
