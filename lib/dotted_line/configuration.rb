require "openssl"

module DottedLine
  class Configuration
    attr_accessor :authenticate_admin,
      :default_sender_email,
      :signing_certificate,
      :signing_private_key,
      :tsa_url,
      :tsa_timeout,
      :tsa_client,
      :tsa_trust_anchors,
      :webauthn_origin,
      :webauthn_rp_id,
      :pdf_stamper,
      :pdf_sealer,
      :otp_ttl,
      :otp_max_attempts,
      :sms_adapter,
      :app_name,
      :parent_mailer,
      :parent_controller,
      :current_admin_email,
      :authenticate_user,
      :current_user_email,
      :current_user_name

    def initialize
      @authenticate_admin = nil
      @default_sender_email = "noreply@example.com"
      @signing_certificate = nil
      @signing_private_key = nil
      @tsa_url = nil
      @tsa_timeout = 15
      @tsa_client = nil
      @tsa_trust_anchors = nil
      @webauthn_origin = nil
      @webauthn_rp_id = nil
      @pdf_stamper = nil
      @pdf_sealer = nil
      @otp_ttl = 15.minutes
      @otp_max_attempts = 5
      @sms_adapter = nil
      @app_name = "DottedLine"
      @parent_mailer = "ActionMailer::Base"
      @parent_controller = "ActionController::Base"
      @current_admin_email = nil
      @authenticate_user = nil
      @current_user_email = nil
      @current_user_name = nil
      @pem_io_mutex = Mutex.new
    end

    def resolved_pdf_stamper
      @pdf_stamper || DottedLine::PdfStampers::PrawnCombinePdf.new
    end

    def resolved_pdf_sealer
      @pdf_sealer || DottedLine::PdfSealers::Pkcs7.new
    end

    def resolved_tsa_client
      return @tsa_client if @tsa_client
      return nil if tsa_url.blank?

      DottedLine::TsaClient.new(url: tsa_url, timeout: tsa_timeout)
    end

    def resolved_tsa_trust_anchors
      return [] if tsa_trust_anchors.nil? || tsa_trust_anchors == []

      sources = tsa_trust_anchors.is_a?(Array) ? tsa_trust_anchors : [ tsa_trust_anchors ]
      certs = sources.flat_map do |source|
        if source.is_a?(OpenSSL::X509::Certificate)
          [ source ]
        else
          pem_text = read_pem_source(source)
          parsed = pem_text.scan(/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m).map do |cert_pem|
            OpenSSL::X509::Certificate.new(cert_pem)
          end
          raise ConfigurationError, "tsa_trust_anchors entry did not contain a valid PEM certificate" if parsed.empty?

          parsed
        end
      end

      raise ConfigurationError, "tsa_trust_anchors is configured but no valid PEM certificates were found" if certs.empty?

      certs
    rescue Errno::ENOENT, OpenSSL::X509::CertificateError => e
      raise ConfigurationError, "Invalid tsa_trust_anchors configuration: #{e.message}"
    end

    def resolved_webauthn_rp_id
      return webauthn_rp_id.to_s if webauthn_rp_id.present?
      return nil if webauthn_origin.blank?

      URI.parse(webauthn_origin.to_s).host
    rescue URI::InvalidURIError
      nil
    end

    def resolved_signing_certificate
      resolve_certificate(signing_certificate)
    end

    def resolved_signing_private_key
      return nil if signing_private_key.blank?

      key = signing_private_key.is_a?(OpenSSL::PKey::PKey) ? signing_private_key : OpenSSL::PKey.read(read_pem_source(signing_private_key))
      raise ConfigurationError, "signing_private_key must be an RSA key" unless key.is_a?(OpenSSL::PKey::RSA)

      key
    end

    private

    def resolve_certificate(source)
      return nil if source.blank?
      return source if source.is_a?(OpenSSL::X509::Certificate)

      OpenSSL::X509::Certificate.new(read_pem_source(source))
    end

    def read_pem_source(source)
      return source.string.dup if source.is_a?(StringIO)

      if source.respond_to?(:read)
        return @pem_io_mutex.synchronize do
          source.rewind if source.respond_to?(:rewind)
          content = source.read
          source.rewind if source.respond_to?(:rewind)
          content
        end
      end
      return File.read(source) if source.is_a?(Pathname) || (source.is_a?(String) && !source.include?("-----BEGIN") && File.exist?(source))

      source.to_s
    end
  end
end
