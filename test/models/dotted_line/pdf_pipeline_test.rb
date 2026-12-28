require "test_helper"

module DottedLine
  class PdfPipelineTest < ActiveSupport::TestCase
    test "prawn combine_pdf stamper overlays fields including rotated pages and appends audit certificate" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf, text: "Rotated Master Contract", rotate: 90)
      signature_request.save!

      alex = dotted_line_signers(:alex)
      signature_request.fields.create!(signer: alex, field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06, value: alex.name, signature_data: SAMPLE_PNG_DATA_URL, filled_at: Time.current)
      signature_request.fields.create!(signer: alex, field_type: "text", page: 1, x: 0.1, y: 0.5, width: 0.3, height: 0.04, value: "VP of Operations", filled_at: Time.current)
      signature_request.fields.create!(signer: alex, field_type: "date", page: 1, x: 0.5, y: 0.5, width: 0.2, height: 0.04, value: "2026-12-01", filled_at: Time.current)
      signature_request.fields.create!(signer: alex, field_type: "checkbox", page: 1, x: 0.1, y: 0.4, width: 0.03, height: 0.03, value: "true", filled_at: Time.current)
      signature_request.send_out!(actor_email: "admin@example.com")

      stamped_bytes = PdfStampers::PrawnCombinePdf.new.stamp(signature_request:)
      reader = PDF::Reader.new(StringIO.new(stamped_bytes))

      assert_equal 2, reader.page_count
      assert_equal 90, reader.pages[0].attributes[:Rotate]
      assert_includes reader.pages[0].text, "VP of Operations"
      assert_includes reader.pages[0].text, "2026-12-01"
      assert_includes reader.pages[1].text, "Certificate of Completion"
      assert_includes reader.pages[1].text, signature_request.original_sha256
      assert_includes reader.pages[1].text, signature_request.audit_chain_head_sha256
    end

    test "stamper shrinks characters that are wider than a narrow field" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      alex = dotted_line_signers(:alex)
      signature_request.fields.create!(signer: alex, field_type: "text", page: 1, x: 0.1, y: 0.1, width: 0.025, height: 0.042, value: "M", filled_at: Time.current)
      signature_request.fields.create!(signer: alex, field_type: "initials", page: 1, x: 0.5, y: 0.1, width: 0.025, height: 0.042, value: "W", filled_at: Time.current)
      signature_request.fields.create!(signer: alex, field_type: "text", page: 1, x: 0.1, y: 0.2, width: 0.0133, height: 0.06, value: "z", filled_at: Time.current)

      page_text = PDF::Reader.new(StringIO.new(PdfStampers::PrawnCombinePdf.new.stamp(signature_request:))).pages.first.text

      assert_match(/M\s+W/, page_text)
      assert_includes page_text, "z"
    end

    test "pkcs7 sealer embeds PKCS7 signature via rubrik and timestamps final digest via TSA client" do
      cert, key = generate_test_certificate_and_key
      signature_request = dotted_line_signature_requests(:draft_nda)
      raw_pdf = build_sample_pdf(text: "Sealable PDF")
      fake_tsr = "\x30\x82\x00\x05fake-tsr".b

      fake_tsa = mock("tsa_client")
      fake_tsa.expects(:timestamp_digest).with { |hex| hex.match?(/\A[0-9a-f]{64}\z/) }.returns(fake_tsr)

      DottedLine.configure do |config|
        config.signing_certificate = cert
        config.signing_private_key = key
        config.tsa_client = fake_tsa
      end

      result = PdfSealers::Pkcs7.new.seal(pdf_bytes: raw_pdf, signature_request:)

      assert result.pkcs7_signed
      assert_equal fake_tsr, result.tsa_token
      assert_includes result.pdf_bytes, "/ByteRange".b
      assert_includes result.pdf_bytes, "/adbe.pkcs7.detached".b
      assert_equal 1, PDF::Reader.new(StringIO.new(result.pdf_bytes)).page_count
    end

    test "pkcs7 sealer fails closed if only one of signing certificate or key is configured" do
      cert, _key = generate_test_certificate_and_key
      DottedLine.configure { |config| config.signing_certificate = cert }

      assert_raises(DottedLine::ConfigurationError) do
        PdfSealers::Pkcs7.new.seal(pdf_bytes: build_sample_pdf, signature_request: dotted_line_signature_requests(:draft_nda))
      end
    end

    test "signing private key must be an RSA key" do
      DottedLine.configure { |config| config.signing_private_key = OpenSSL::PKey::EC.generate("prime256v1") }

      assert_raises(DottedLine::ConfigurationError) { DottedLine.configuration.resolved_signing_private_key }
    end

    test "stamper places fields inside a page box that does not start at the origin" do
      combined = CombinePDF.parse(build_sample_pdf(text: "Offset Box Contract"))
      combined.pages.first[:MediaBox] = [ 100, 200, 712, 992 ]
      combined.pages.first[:CropBox] = { is_reference_only: true, referenced_object: { indirect_without_dictionary: [ 100, 200, 712, 992 ] } }
      signature_request = dotted_line_signature_requests(:draft_nda)
      signature_request.original_pdf.attach(io: StringIO.new(combined.to_pdf), filename: "offset.pdf", content_type: "application/pdf")
      signature_request.save!
      signature_request.fields.create!(signer: dotted_line_signers(:alex), field_type: "text", page: 1, x: 0.0, y: 0.95, width: 0.3, height: 0.04, value: "OFFSETMARKER", filled_at: Time.current)

      reader = PDF::Reader.new(StringIO.new(PdfStampers::PrawnCombinePdf.new.stamp(signature_request:)))
      receiver = PDF::Reader::PageTextReceiver.new
      reader.pages.first.walk(receiver)
      marker = receiver.runs(rect: nil).find { |run| run.text.include?("OFFSETMARKER") }

      assert marker, "marker text was not stamped"
      assert_operator marker.x, :>=, 100
      assert_operator marker.y, :>=, 200
    end

    test "tsa client sends only the 32-byte SHA-256 digest and validates RFC 3161 response" do
      cert, key = generate_test_certificate_and_key
      digest_hex = Digest::SHA256.hexdigest("confidential pdf bytes that must never leave the server")
      tsa_url = "https://tsa.example.test/tsr"

      captured_tsq = nil
      stub_request(:post, tsa_url).to_return do |request|
        captured_tsq = OpenSSL::Timestamp::Request.new(request.body)
        factory = OpenSSL::Timestamp::Factory.new
        factory.gen_time = Time.now.utc
        factory.serial_number = 42
        factory.default_policy_id = "1.2.3.4"
        factory.allowed_digests = [ "sha256" ]
        tsr = factory.create_timestamp(key, cert, captured_tsq)
        { status: 200, body: tsr.to_der, headers: { "Content-Type" => "application/timestamp-reply" } }
      end

      client = TsaClient.new(url: tsa_url)
      tsr_der = client.timestamp_digest(digest_hex)

      assert_equal [ digest_hex ].pack("H*"), captured_tsq.message_imprint
      assert_equal "SHA256", captured_tsq.algorithm
      parsed = OpenSSL::Timestamp::Response.new(tsr_der)
      assert_equal OpenSSL::Timestamp::Response::GRANTED, parsed.status
      assert_equal [ digest_hex ].pack("H*"), parsed.token_info.message_imprint
    end

    test "tsa client raises TsaError on HTTP failure" do
      stub_request(:post, "https://tsa.example.test/tsr").to_return(status: 503, body: "Service Unavailable")

      assert_raises(DottedLine::TsaError) do
        TsaClient.new(url: "https://tsa.example.test/tsr").timestamp_digest("a" * 64)
      end
    end

    test "tsa client rejects missing nonce and untrusted TSA certificates when trust anchors are configured" do
      tsa_cert, tsa_key = generate_test_certificate_and_key
      other_cert, _other_key = generate_test_certificate_and_key
      digest_hex = Digest::SHA256.hexdigest("tsa check")
      tsa_url = "https://tsa.example.test/tsr"

      stub_request(:post, tsa_url).to_return do |request|
        incoming = OpenSSL::Timestamp::Request.new(request.body)
        no_nonce_req = OpenSSL::Timestamp::Request.new
        no_nonce_req.algorithm = incoming.algorithm
        no_nonce_req.message_imprint = incoming.message_imprint
        no_nonce_req.cert_requested = true
        factory = OpenSSL::Timestamp::Factory.new
        factory.gen_time = Time.now.utc
        factory.serial_number = 77
        factory.default_policy_id = "1.2.3.4"
        factory.allowed_digests = [ "sha256" ]
        { status: 200, body: factory.create_timestamp(tsa_key, tsa_cert, no_nonce_req).to_der }
      end

      assert_raises(DottedLine::TsaError) do
        TsaClient.new(url: tsa_url).timestamp_digest(digest_hex)
      end

      stub_request(:post, tsa_url).to_return do |request|
        incoming = OpenSSL::Timestamp::Request.new(request.body)
        factory = OpenSSL::Timestamp::Factory.new
        factory.gen_time = Time.now.utc
        factory.serial_number = 78
        factory.default_policy_id = "1.2.3.4"
        factory.allowed_digests = [ "sha256" ]
        { status: 200, body: factory.create_timestamp(tsa_key, tsa_cert, incoming).to_der }
      end

      DottedLine.configure { |c| c.tsa_trust_anchors = [ other_cert ] }
      assert_raises(DottedLine::TsaError) do
        TsaClient.new(url: tsa_url).timestamp_digest(digest_hex)
      end

      DottedLine.configure { |c| c.tsa_trust_anchors = [ tsa_cert ] }
      assert TsaClient.new(url: tsa_url).timestamp_digest(digest_hex).present?
    end

    test "tsa_trust_anchors rewinds IO sources across repeated calls and fails closed on missing or invalid entries" do
      tsa_cert, _tsa_key = generate_test_certificate_and_key
      io_source = StringIO.new(tsa_cert.to_pem)

      DottedLine.configure { |c| c.tsa_trust_anchors = [ io_source ] }
      first = DottedLine.configuration.resolved_tsa_trust_anchors
      second = DottedLine.configuration.resolved_tsa_trust_anchors
      assert_equal 1, first.size
      assert_equal 1, second.size
      assert_equal tsa_cert.to_der, second.first.to_der

      bare_io = StringIO.new(tsa_cert.to_pem)
      DottedLine.configure { |c| c.tsa_trust_anchors = bare_io }
      assert_equal 1, DottedLine.configuration.resolved_tsa_trust_anchors.size
      assert_equal 1, DottedLine.configuration.resolved_tsa_trust_anchors.size

      Tempfile.create([ "tsa-ca", ".pem" ]) do |tmp|
        tmp.write(tsa_cert.to_pem)
        tmp.flush
        File.open(tmp.path, "r") do |shared_file|
          DottedLine.configure { |c| c.tsa_trust_anchors = shared_file }
          counts = 4.times.map do
            Thread.new do
              50.times.map { DottedLine.configuration.resolved_tsa_trust_anchors.size }
            end
          end.flat_map(&:value)
          assert counts.all?(1), "Expected every concurrent read to return 1 certificate, got: #{counts.uniq.inspect}"
        end
      end

      Tempfile.create(anonymous: true) do |anon|
        anon.write(tsa_cert.to_pem)
        anon.flush
        DottedLine.configure { |c| c.tsa_trust_anchors = anon }
        assert_equal 1, DottedLine.configuration.resolved_tsa_trust_anchors.size
      end

      [ "", "   ", "/nonexistent/path/tsa-ca.pem" ].each do |bad_value|
        DottedLine.configure { |c| c.tsa_trust_anchors = bad_value }
        assert_raises(DottedLine::ConfigurationError) do
          DottedLine.configuration.resolved_tsa_trust_anchors
        end
      end

      DottedLine.configure { |c| c.tsa_trust_anchors = [ tsa_cert, "/nonexistent/path/second-ca.pem" ] }
      assert_raises(DottedLine::ConfigurationError) do
        DottedLine.configuration.resolved_tsa_trust_anchors
      end
    end
  end
end
