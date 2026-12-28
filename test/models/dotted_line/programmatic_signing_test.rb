require "test_helper"

module DottedLine
  class ProgrammaticSigningTest < ActiveSupport::TestCase
    test "sign_programmatically! uses programmatic auth_mode, records honest audit trail, coerces checkbox booleans, and preserves selectable PDF text" do
      pub, priv = generate_ed25519_keypair
      key = SigningKey.register!(
        owner_name: "Alexandria Montgomery-Chen",
        owner_email: "alex@acme.example.com",
        label: "Automated CoC Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      saved = SavedSignature.create!(
        owner_email: "alex@acme.example.com",
        label: "Blue Ink",
        kind: "signature",
        signature_data: SAMPLE_PNG_DATA_URL,
        text_value: "Alexandria Montgomery-Chen"
      )

      invalid_saved = SavedSignature.new(owner_email: "alex@acme.example.com", label: "Bad", kind: "signature", signature_data: "data:image/png;base64,not-a-png")
      refute invalid_saved.valid?

      pdf_bytes = build_sample_pdf(text: "Certificate of Conformance Selectable Text 98765")
      photo_bytes = DottedLineTestHelpers.build_valid_png

      ActionMailer::Base.deliveries.clear
      request = SignatureRequest.sign_programmatically!(
        pdf: { io: StringIO.new(pdf_bytes), filename: "coc-100.pdf", content_type: "application/pdf" },
        title: "CoC Lot #100",
        signer_name: "Alexandria Montgomery-Chen",
        signer_email: "alex@acme.example.com",
        actor_email: "jobs@acme.example.com",
        signing_key: key,
        private_key: priv,
        saved_signature: saved,
        fields: [
          { field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06 },
          { field_type: "date", page: 1, x: 0.5, y: 0.7, width: 0.18, height: 0.04, value: "2026-12-01" },
          { field_type: "checkbox", page: 1, x: 0.1, y: 0.6, width: 0.03, height: 0.03, value: true }
        ],
        evidence: [
          { label: "Lot Photo", kind: "photo", file: { io: StringIO.new(photo_bytes), filename: "lot.png", content_type: "image/png" } }
        ]
      )

      assert request.completed?
      assert request.verify_audit_chain
      signer = request.signers.first
      assert signer.programmatic?
      assert_nil signer.token_digest
      refute_includes request.audit_events.pluck(:event_type), "signer_notified"
      signed_event = request.audit_events.find_by!(event_type: "signer_signed")
      assert_equal true, signed_event.payload["programmatic"]
      assert_equal "jobs@acme.example.com", signed_event.payload["initiated_by_email"]
      assert_equal "true", request.fields.find_by!(field_type: "checkbox").value
      assert_equal 1, request.key_signatures.count
      assert request.key_signatures.first.verification_result.valid?
      perform_enqueued_jobs(only: ActionMailer::MailDeliveryJob)
      assert_equal 2, ActionMailer::Base.deliveries.size
      assert ActionMailer::Base.deliveries.all? { |mail| mail.subject.include?("Completed") }

      reader = PDF::Reader.new(StringIO.new(request.signed_pdf.download))
      assert_includes reader.pages.first.text, "Certificate of Conformance Selectable Text 98765"
      cert_text = reader.pages.last.text
      assert_includes cert_text, "Auth: Programmatic"
      assert_includes cert_text, "jobs@acme.example.com"
      refute_includes cert_text, "Auth: Email Link"
      assert_includes cert_text, "Audit Chain Integrity: Verified"
      assert_includes cert_text, signed_event.event_hash
    end

    test "sign_programmatically! requires proof of signer, enforces saved signature ownership, and rolls back on failure" do
      pdf_bytes = build_sample_pdf(text: "Validation Check")
      other_saved = SavedSignature.create!(owner_email: "other@example.com", label: "Other", kind: "signature", text_value: "Other")

      assert_no_difference -> { SignatureRequest.count } do
        assert_raises(SigningError) do
          SignatureRequest.sign_programmatically!(
            pdf: pdf_bytes,
            title: "No Proof",
            signer_name: "Alex",
            signer_email: "alex@example.com"
          )
        end
      end

      assert_no_difference -> { SignatureRequest.count } do
        assert_raises(SigningError) do
          SignatureRequest.sign_programmatically!(
            pdf: pdf_bytes,
            title: "Wrong Owner",
            signer_name: "Alex",
            signer_email: "alex@example.com",
            saved_signature: other_saved
          )
        end
      end

      alex_saved = SavedSignature.create!(owner_email: "alex@example.com", label: "Alex", kind: "signature", text_value: "Alex")
      assert_no_difference [ -> { SignatureRequest.count }, -> { ActiveStorage::Blob.count } ] do
        assert_raises(SigningError) do
          SignatureRequest.sign_programmatically!(
            pdf: pdf_bytes,
            title: "Missing Required Field",
            signer_name: "Alex",
            signer_email: "alex@example.com",
            saved_signature: alex_saved,
            fields: [ { field_type: "text", page: 1, x: 0.1, y: 0.5, width: 0.2, height: 0.04, required: true } ]
          )
        end
      end
    end

    test "seal_package! seals a collector-key-only photo package programmatically and rolls back on failure" do
      pub, priv = generate_ed25519_keypair
      driver_key = SigningKey.register!(
        owner_name: "Casey Driver",
        owner_email: "driver@windrush.example.com",
        label: "Truck Key",
        key_type: "ed25519",
        public_key_pem: pub
      )

      assert_no_difference -> { SignatureRequest.count } do
        assert_raises(SigningError) do
          SignatureRequest.seal_package!(title: "Empty Package", collector_key: driver_key, private_key: priv)
        end
      end

      package = SignatureRequest.seal_package!(
        title: "Automated PoD #55",
        collector_key: driver_key,
        private_key: priv,
        evidence: [
          { label: "Pallet Photo", kind: "photo", file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "pallet.png", content_type: "image/png" } }
        ]
      )

      assert package.completed?
      assert package.signed_pdf.attached?
      assert package.package_merkle_root.present?
    end

    test "sign_programmatically! purges earlier uploaded blobs if a later evidence item is malformed" do
      pdf_bytes = build_sample_pdf(text: "Cleanup Scope PDF")
      alex_saved = SavedSignature.create!(owner_email: "alex@example.com", label: "Alex", kind: "signature", text_value: "Alex")

      assert_no_difference [ -> { SignatureRequest.count }, -> { ActiveStorage::Blob.count } ] do
        assert_raises(KeyError) do
          SignatureRequest.sign_programmatically!(
            pdf: pdf_bytes,
            title: "Malformed Later Evidence",
            signer_name: "Alex",
            signer_email: "alex@example.com",
            saved_signature: alex_saved,
            evidence: [
              { label: "Good Photo", kind: "photo", file: { io: StringIO.new(DottedLineTestHelpers.build_valid_png), filename: "good.png", content_type: "image/png" } },
              { label: "Broken Evidence", kind: "photo", file: { filename: "missing-io.png" } }
            ]
          )
        end
      end
    end

    test "SavedSignature and Field validate all PNG color types and reject bombs before Prawn inflation" do
      corrupt_png = "data:image/png;base64,#{Base64.strict_encode64("\x89PNG\r\n\x1A\ncorrupt".b)}"
      sig = SavedSignature.new(owner_email: "alex@example.com", label: "Bad", kind: "signature", signature_data: corrupt_png)
      refute sig.valid?
      assert sig.errors[:signature_data].any?

      chunk = lambda { |type, data| [ data.bytesize ].pack("N") + type + data + [ Zlib.crc32(type + data) ].pack("N") }
      build_png = lambda do |width:, height:, bits: 8, color_type: 2, interlace: 0, raw_pixels: nil, extra_chunks: []|
        channels = { 0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4 }.fetch(color_type)
        row_bytes = 1 + ((width * bits * channels) + 7) / 8
        pixels = raw_pixels || ("\x00".b * (height * row_bytes))
        ihdr = [ width, height, bits, color_type, 0, 0, interlace ].pack("NNCCCCC")
        plte = color_type == 3 ? [ chunk.call("PLTE", "\x00\x00\x00\xff\xff\xff".b) ] : []
        idat = chunk.call("IDAT", Zlib::Deflate.deflate(pixels))
        raw = "\x89PNG\r\n\x1A\n".b + chunk.call("IHDR", ihdr) + plte.join + extra_chunks.join + idat + chunk.call("IEND", "".b)
        "data:image/png;base64,#{Base64.strict_encode64(raw)}"
      end

      valid_matrix = [
        { color_type: 0, bits: 1 },
        { color_type: 0, bits: 2 },
        { color_type: 0, bits: 4 },
        { color_type: 0, bits: 8 },
        { color_type: 0, bits: 16 },
        { color_type: 0, bits: 8, extra_chunks: [ chunk.call("tRNS", "\x00\x00".b) ] },
        { color_type: 2, bits: 8 },
        { color_type: 2, bits: 16 },
        { color_type: 2, bits: 8, extra_chunks: [ chunk.call("tRNS", "\x00\x00\x00\x00\x00\x00".b) ] },
        { color_type: 3, bits: 1 },
        { color_type: 3, bits: 2 },
        { color_type: 3, bits: 4 },
        { color_type: 3, bits: 8 },
        { color_type: 3, bits: 8, extra_chunks: [ chunk.call("tRNS", "\x00\xff".b) ] },
        { color_type: 4, bits: 8 },
        { color_type: 4, bits: 16 },
        { color_type: 6, bits: 8 },
        { color_type: 6, bits: 16 }
      ]

      valid_matrix.each do |opts|
        url = build_png.call(width: 5, height: 3, **opts)
        valid_sig = SavedSignature.new(owner_email: "alex@example.com", label: "Matrix", kind: "signature", signature_data: url)
        assert valid_sig.valid?, "Expected valid for #{opts.inspect}: #{valid_sig.errors.full_messages.join(', ')}"
      end

      interlaced_url = build_png.call(width: 1, height: 1, interlace: 1)
      interlaced_sig = SavedSignature.new(owner_email: "alex@example.com", label: "Interlaced", kind: "signature", signature_data: interlaced_url)
      refute interlaced_sig.valid?
      assert_includes interlaced_sig.errors[:signature_data].join(" "), "non-interlaced"

      bomb_url = build_png.call(width: 20_000, height: 20_000, interlace: 0, raw_pixels: "\x00\x00\x00\x00".b)
      bomb_sig = SavedSignature.new(owner_email: "alex@example.com", label: "Bomb", kind: "signature", signature_data: bomb_url)
      refute bomb_sig.valid?
      assert_includes bomb_sig.errors[:signature_data].join(" "), "dimensions"

      short_url = build_png.call(width: 4, height: 4, color_type: 2, raw_pixels: "\x00".b * (4 * 13 - 1))
      refute SavedSignature.new(owner_email: "alex@example.com", label: "Short", kind: "signature", signature_data: short_url).valid?

      long_url = build_png.call(width: 4, height: 4, color_type: 2, raw_pixels: "\x00".b * (4 * 13 + 1))
      refute SavedSignature.new(owner_email: "alex@example.com", label: "Long", kind: "signature", signature_data: long_url).valid?

      padded_ihdr = [ 1, 1, 8, 2, 0, 0, 0 ].pack("NNCCCCC")
      padded_idat = Zlib::Deflate.deflate("\x00\x01\x02\x03".b) + "\x00\x00".b
      padded_raw = "\x89PNG\r\n\x1A\n".b + chunk.call("IHDR", padded_ihdr) + chunk.call("IDAT", padded_idat) + chunk.call("IEND", "".b)
      padded_url = "data:image/png;base64,#{Base64.strict_encode64(padded_raw)}"
      padded_sig = SavedSignature.new(owner_email: "alex@example.com", label: "Padded IDAT", kind: "signature", signature_data: padded_url)
      assert padded_sig.valid?, padded_sig.errors.full_messages.join(", ")

      huge_inflate_url = build_png.call(width: 8, height: 8, color_type: 2, raw_pixels: ("\x00".b * 50_000_000))
      Prawn::Images::PNG.expects(:new).never
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      inflated_bomb_sig = SavedSignature.new(owner_email: "alex@example.com", label: "Inflate Bomb", kind: "signature", signature_data: huge_inflate_url)
      refute inflated_bomb_sig.valid?
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert_operator elapsed, :<, 0.5, "Bounded inflate should abort immediately without full decompression"
      assert_includes inflated_bomb_sig.errors[:signature_data].join(" "), "decodable"

      request = dotted_line_signature_requests(:draft_nda)
      field = request.fields.build(field_type: "signature", page: 1, x: 0.1, y: 0.1, width: 0.2, height: 0.05, signature_data: bomb_url)
      refute field.valid?
      assert_includes field.errors[:signature_data].join(" "), "dimensions"

      dup_ihdr_url = build_png.call(width: 2, height: 2, color_type: 2, extra_chunks: [ chunk.call("IHDR", [ 20_000, 20_000, 8, 2, 0, 0, 0 ].pack("NNCCCCC")) ])
      refute SavedSignature.new(owner_email: "alex@example.com", label: "Dup IHDR", kind: "signature", signature_data: dup_ihdr_url).valid?

      bad_trns_url = build_png.call(width: 2, height: 2, color_type: 6, extra_chunks: [ chunk.call("tRNS", "\x00\x00".b) ])
      refute SavedSignature.new(owner_email: "alex@example.com", label: "RGBA tRNS", kind: "signature", signature_data: bad_trns_url).valid?
    end
  end
end
