module DottedLine
  module ApplicationHelper
    def dotted_line_importmap_json
      JSON.generate(
        imports: {
          "@hotwired/turbo" => asset_path("dotted_line/vendor/turbo.js"),
          "@hotwired/stimulus" => asset_path("dotted_line/vendor/stimulus.js"),
          "pdfjs-dist" => asset_path("dotted_line/vendor/pdf.min.js"),
          "dotted_line/pdf_document_options" => asset_path("dotted_line/pdf_document_options.js"),
          "dotted_line/controllers/builder_controller" => asset_path("dotted_line/controllers/builder_controller.js"),
          "dotted_line/controllers/signer_controller" => asset_path("dotted_line/controllers/signer_controller.js"),
          "dotted_line/controllers/signature_pad_controller" => asset_path("dotted_line/controllers/signature_pad_controller.js"),
          "dotted_line/controllers/dialog_controller" => asset_path("dotted_line/controllers/dialog_controller.js"),
          "dotted_line/controllers/flash_controller" => asset_path("dotted_line/controllers/flash_controller.js"),
          "dotted_line/controllers/passkey_controller" => asset_path("dotted_line/controllers/passkey_controller.js"),
          "dotted_line/controllers/key_auth_controller" => asset_path("dotted_line/controllers/key_auth_controller.js"),
          "dotted_line/controllers/in_person_controller" => asset_path("dotted_line/controllers/in_person_controller.js"),
          "dotted_line/controllers/saved_signature_controller" => asset_path("dotted_line/controllers/saved_signature_controller.js")
        }
      )
    end

    def dotted_line_pdfjs_wasm_assets
      {
        "jbig2.wasm" => asset_path("dotted_line/vendor/wasm/jbig2.wasm"),
        "openjpeg.wasm" => asset_path("dotted_line/vendor/wasm/openjpeg.wasm"),
        **Engine.pdfjs_cmaps.to_h { |path| [ File.basename(path), asset_path(path) ] }
      }
    end

    def dotted_line_status_badge_class(status)
      case status.to_s
      when "completed", "signed", "active", "valid", "valid_before_revocation", "valid_historical"
        "dl-badge dl-badge-success"
      when "sent", "notified", "rotated"
        "dl-badge dl-badge-info"
      when "compromised_window_uncorroborated", "unsupported_algorithm"
        "dl-badge dl-badge-warning"
      when "declined", "revoked", "invalid_signature", "revoked_at_signing_time"
        "dl-badge dl-badge-danger"
      else
        "dl-badge dl-badge-neutral"
      end
    end

    def dotted_line_key_type_label(key_type)
      case key_type.to_s
      when "ed25519" then "Ed25519"
      when "webauthn_es256" then "WebAuthn Passkey (ES256)"
      when "x509_rsa" then "X.509 RSA"
      when "x509_ecdsa" then "X.509 ECDSA"
      when "ml_dsa_44" then "ML-DSA-44 (FIPS 204)"
      when "ml_dsa_65" then "ML-DSA-65 (FIPS 204)"
      when "ml_dsa_87" then "ML-DSA-87 (FIPS 204)"
      when "slh_dsa" then "SLH-DSA (FIPS 205)"
      else key_type.to_s.titleize
      end
    end

    def dotted_line_key_type_options(include_passkey: false, passkey_first: false)
      options = [
        [ "Ed25519", "ed25519" ],
        [ "X.509 RSA", "x509_rsa" ],
        [ "X.509 ECDSA", "x509_ecdsa" ]
      ]

      if include_passkey
        passkey_option = [ "WebAuthn Passkey (ES256)", "webauthn_es256" ]
        if passkey_first
          options.unshift(passkey_option)
        else
          options.insert(1, passkey_option)
        end
      end

      if SigningKey.post_quantum_supported?
        options.concat(
          [
            [ "ML-DSA-44 (FIPS 204)", "ml_dsa_44" ],
            [ "ML-DSA-65 (FIPS 204)", "ml_dsa_65" ],
            [ "ML-DSA-87 (FIPS 204)", "ml_dsa_87" ],
            [ "SLH-DSA (FIPS 205)", "slh_dsa" ]
          ]
        )
      end

      options
    end

    def dotted_line_auth_mode_options
      [
        [ "Email Link", "email_link" ],
        [ "Email OTP", "email_otp" ],
        [ "SMS OTP", "sms_otp" ],
        [ "In-Person (GPS + Collector Key)", "in_person" ],
        [ "Cryptographic Key / WebAuthn", "key" ]
      ]
    end

    def dotted_line_format_utc(time)
      return "-" unless time

      time.utc.strftime("%Y-%m-%d %H:%M UTC")
    end

    def dotted_line_serialize_fields(fields)
      fields.map do |field|
        {
          id: field.id,
          field_type: field.field_type,
          signer_id: field.signer_id,
          signer_name: field.signer&.name,
          role: field.role || field.signer&.role,
          label: field.label,
          display_label: field.display_label,
          required: field.required,
          page: field.page,
          x: field.x,
          y: field.y,
          width: field.width,
          height: field.height,
          value: field.value,
          signature_data: field.signature_data
        }
      end
    end
  end
end
