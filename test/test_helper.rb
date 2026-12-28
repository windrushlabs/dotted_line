ENV["RAILS_ENV"] = "test"

require_relative "../test/dummy/config/environment"
ActiveRecord::Migrator.migrations_paths = [ File.expand_path("../test/dummy/db/migrate", __dir__) ]
ActiveRecord::Migrator.migrations_paths << File.expand_path("../db/migrate", __dir__)
require "rails/test_help"
require "mocha/minitest"
require "webmock/minitest"
require "combine_pdf"
require "prawn"
require "openssl"
require "base64"
require "zlib"

Prawn::Fonts::AFM.hide_m17n_warning = true

if ActiveSupport::TestCase.respond_to?(:fixture_paths=)
  ActiveSupport::TestCase.fixture_paths = [ File.expand_path("fixtures", __dir__) ]
  ActionDispatch::IntegrationTest.fixture_paths = ActiveSupport::TestCase.fixture_paths
  ActiveSupport::TestCase.file_fixture_path = File.expand_path("fixtures", __dir__) + "/files"
  ActiveSupport::TestCase.fixtures :all
end

module DottedLineTestHelpers
  def self.build_valid_png
    chunk = ->(type, data) do
      [ data.bytesize ].pack("N") + type + data + [ Zlib.crc32(type + data) ].pack("N")
    end
    ihdr = [ 2, 2, 8, 6, 0, 0, 0 ].pack("NNCCCCC")
    raw_scanlines = ("\x00" + "\x11\x18\x27\xFF" * 2) * 2
    idat = Zlib::Deflate.deflate(raw_scanlines)
    "\x89PNG\r\n\x1A\n".b + chunk.call("IHDR", ihdr) + chunk.call("IDAT", idat) + chunk.call("IEND", "".b)
  end

  SAMPLE_PNG_DATA_URL = "data:image/png;base64,#{Base64.strict_encode64(build_valid_png)}".freeze

  def build_sample_pdf(text: "Acme Conglomerated Enterprises Agreement", pages: 1, rotate: 0)
    pdf = Prawn::Document.new(page_size: "LETTER") do |doc|
      pages.times do |idx|
        doc.start_new_page if idx > 0
        doc.text "#{text} — Page #{idx + 1}"
      end
    end
    bytes = pdf.render
    return bytes if rotate.zero?

    combined = CombinePDF.parse(bytes)
    combined.pages.each { |p| p[:Rotate] = rotate }
    combined.to_pdf
  end

  def attach_sample_pdf(record, attachment_name = :original_pdf, filename: "agreement.pdf", text: "Sample Agreement", rotate: 0)
    bytes = build_sample_pdf(text:, rotate:)
    record.public_send(attachment_name).attach(
      io: StringIO.new(bytes),
      filename:,
      content_type: "application/pdf"
    )
    bytes
  end

  def generate_ed25519_keypair
    key = OpenSSL::PKey.generate_key("ED25519")
    [ key.public_to_pem, key.private_to_pem ]
  end

  def generate_pq_keypair(algorithm = "ML-DSA-65")
    key = OpenSSL::PKey.generate_key(algorithm)
    [ key.public_to_pem, key.private_to_pem ]
  end

  def sign_payload_with_ed25519(private_key_pem, payload_json)
    pkey = OpenSSL::PKey.read(private_key_pem)
    Base64.strict_encode64(pkey.sign(nil, payload_json))
  end
  alias_method :sign_payload_with_raw_key, :sign_payload_with_ed25519

  def build_projected_fields_sha256(signer, field_values = {})
    DottedLine::Signer.compute_fields_sha256(signer.fields.to_a, field_values)
  end

  def build_signing_payload(signer, field_values: {}, consented_at: Time.current.utc)
    DottedLine::AuditEvent.canonical_json(
      signature_request_id: signer.signature_request_id,
      original_sha256: signer.signature_request.original_sha256,
      package_merkle_root: signer.signature_request.current_package_merkle_root,
      signer_id: signer.id,
      signer_email: signer.email,
      role: signer.role,
      consented: true,
      consented_at: consented_at.utc.iso8601(6),
      fields_sha256: build_projected_fields_sha256(signer, field_values)
    )
  end

  def build_collector_attestation_payload(signer, field_values: {}, gps: {}, collector_email:, attested_at: Time.current.utc)
    DottedLine::AuditEvent.canonical_json(
      purpose: "collector_attestation",
      signature_request_id: signer.signature_request_id,
      original_sha256: signer.signature_request.original_sha256,
      package_merkle_root: signer.signature_request.current_package_merkle_root,
      signer_id: signer.id,
      signer_email: signer.email,
      role: signer.role,
      consented: true,
      fields_sha256: build_projected_fields_sha256(signer, field_values),
      gps: gps.stringify_keys,
      collector_email: collector_email.to_s.strip.downcase,
      attested_at: attested_at.utc.iso8601(6)
    )
  end

  def sign_with_test_key!(signer, signing_key:, private_key_pem:, field_values: {}, consented: true, ip_address: nil, user_agent: nil)
    payload_json = build_signing_payload(signer, field_values:)
    sig_b64 = sign_payload_with_ed25519(private_key_pem, payload_json)
    signer.complete_signing!(
      field_values:,
      consented:,
      signing_key:,
      key_signature_base64: sig_b64,
      key_payload_json: payload_json,
      ip_address:,
      user_agent:
    )
  end

  def complete_in_person_with_test_key!(signer, collector_key:, private_key_pem:, field_values: {}, consented: true, gps: {}, ip_address: nil, user_agent: nil)
    raw_gps = gps.is_a?(Hash) && gps.present? ? gps.stringify_keys : { "status" => "unavailable", "captured_at" => Time.current.utc.iso8601(3) }
    payload_json = build_collector_attestation_payload(signer, field_values:, gps: raw_gps, collector_email: collector_key.owner_email)
    sig_b64 = sign_payload_with_ed25519(private_key_pem, payload_json)
    signer.complete_in_person_signing!(
      field_values:,
      consented:,
      collector_key:,
      collector_signature_base64: sig_b64,
      collector_payload_json: payload_json,
      collector_email: collector_key.owner_email,
      gps: raw_gps,
      ip_address:,
      user_agent:
    )
  end

  def seal_package_with_test_key!(signature_request, collector_key:, private_key_pem:, ip_address: nil, user_agent: nil)
    payload_json = signature_request.collector_package_payload(collector_email: collector_key.owner_email)
    sig_b64 = sign_payload_with_ed25519(private_key_pem, payload_json)
    signature_request.seal_with_collector_key!(
      collector_key:,
      collector_signature_base64: sig_b64,
      collector_payload_json: payload_json,
      collector_email: collector_key.owner_email,
      ip_address:,
      user_agent:
    )
  end

  def generate_test_certificate_and_key(not_before: Time.now - 60, not_after: Time.now + 3600)
    key = OpenSSL::PKey::RSA.generate(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse("/CN=DottedLine Test Sealer/O=Windrush Labs")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = not_before
    cert.not_after = not_after

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:FALSE", true))
    cert.add_extension(ef.create_extension("keyUsage", "digitalSignature", true))
    cert.add_extension(ef.create_extension("extendedKeyUsage", "timeStamping", true))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))

    [ cert, key ]
  end

  def build_rfc3161_token(sha256_hex:, gen_time: Time.now.utc, tsa_cert: nil, tsa_key: nil)
    cert, key = tsa_cert && tsa_key ? [ tsa_cert, tsa_key ] : generate_test_certificate_and_key
    tsq = OpenSSL::Timestamp::Request.new
    tsq.algorithm = "SHA256"
    tsq.message_imprint = [ sha256_hex ].pack("H*")
    tsq.cert_requested = true

    factory = OpenSSL::Timestamp::Factory.new
    factory.gen_time = gen_time.utc
    factory.serial_number = SecureRandom.random_number(100_000) + 1
    factory.default_policy_id = "1.2.3.4"
    factory.allowed_digests = [ "sha256" ]
    factory.create_timestamp(key, cert, tsq).to_der.b
  end

  def reset_dotted_line_config!
    DottedLine.reset_configuration!
    DottedLine.configure do |config|
      config.authenticate_admin = -> { true }
      config.default_sender_email = "signatures@example.com"
      config.app_name = "DottedLine"
    end
  end
end

class ActiveSupport::TestCase
  include ActiveJob::TestHelper
  include DottedLineTestHelpers

  teardown do
    reset_dotted_line_config!
    ActionMailer::Base.deliveries.clear
    WebMock.reset!
  end
end
