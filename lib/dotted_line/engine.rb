module DottedLine
  class Engine < ::Rails::Engine
    isolate_namespace DottedLine

    def self.pdfjs_cmaps
      Dir.glob("dotted_line/vendor/cmaps/*.bcmap", base: root.join("vendor/assets/javascripts"))
    end

    initializer "dotted_line.assets" do |app|
      if app.config.respond_to?(:assets)
        if defined?(Sprockets)
          app.config.assets.precompile += %w[
            dotted_line/application.css
            dotted_line/application.js
            dotted_line/pdf_document_options.js
            dotted_line/controllers/builder_controller.js
            dotted_line/controllers/signer_controller.js
            dotted_line/controllers/signature_pad_controller.js
            dotted_line/controllers/dialog_controller.js
            dotted_line/controllers/flash_controller.js
            dotted_line/controllers/passkey_controller.js
            dotted_line/controllers/key_auth_controller.js
            dotted_line/controllers/in_person_controller.js
            dotted_line/controllers/saved_signature_controller.js
            dotted_line/vendor/turbo.js
            dotted_line/vendor/stimulus.js
            dotted_line/vendor/pdf.min.js
            dotted_line/vendor/pdf.worker.min.js
            dotted_line/vendor/wasm/jbig2.wasm
            dotted_line/vendor/wasm/openjpeg.wasm
          ] + Engine.pdfjs_cmaps
        end
      end
    end

    initializer "dotted_line.filter_parameters" do |app|
      app.config.filter_parameters |= %i[
        token
        otp_code
        signature_data
        key_signature_base64
        secondary_key_signature_base64
        collector_signature_base64
        secondary_collector_signature_base64
        reseal_signature_base64
        secondary_reseal_signature_base64
        private_key
        secondary_private_key
      ]
      app.config.filter_redirect |= [ %r{/s/[^/?#]+} ]
    end
  end
end
