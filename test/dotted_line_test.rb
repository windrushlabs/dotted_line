require "test_helper"

class DottedLineTest < ActiveSupport::TestCase
  test "it has version 0.0.3" do
    assert_equal "0.0.3", DottedLine::VERSION
  end

  test "engine configures parameter and redirect log filters for signing secrets" do
    filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
    filtered = filter.filter(
      token: "raw-token",
      otp_code: "123456",
      signature_data: "data:image/png;base64,abc",
      key_signature_base64: "sig",
      collector_signature_base64: "csig",
      private_key: "pem"
    )
    filtered.each do |key, value|
      assert_equal "[FILTERED]", value, "Expected #{key} to be filtered"
    end

    redirect_filters = Rails.application.config.filter_redirect
    assert redirect_filters.any? { |pattern| pattern.is_a?(Regexp) && pattern.match?("/sign/s/secret-token-123") }
  end

  test "bundled PDF.js WASM decoders, character maps, and vendor licenses are shipped" do
    vendor_dir = DottedLine::Engine.root.join("vendor/assets/javascripts/dotted_line/vendor")
    %w[
      LICENSE-pdfjs-Apache-2.0.txt
      LICENSE-turbo-MIT.txt
      LICENSE-stimulus-MIT.txt
      wasm/jbig2.wasm
      wasm/openjpeg.wasm
      wasm/LICENSE_JBIG2.txt
      wasm/LICENSE_OPENJPEG.txt
      cmaps/90ms-RKSJ-H.bcmap
      cmaps/LICENSE
    ].each do |rel_path|
      assert File.exist?(vendor_dir.join(rel_path)), "Missing vendored file: #{rel_path}"
    end
  end
end
