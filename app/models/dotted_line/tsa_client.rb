require "net/http"
require "openssl"
require "uri"

module DottedLine
  class TsaClient
    attr_reader :url, :timeout

    def self.extract_timestamp(der_bytes, expected_sha256:, trust_anchors: DottedLine.configuration.resolved_tsa_trust_anchors)
      return nil if der_bytes.blank? || expected_sha256.blank? || trust_anchors.blank?

      raw_digest = [ expected_sha256.to_s ].pack("H*")
      return nil unless raw_digest.bytesize == 32

      tsr = OpenSSL::Timestamp::Response.new(der_bytes)
      return nil unless [ OpenSSL::Timestamp::Response::GRANTED, OpenSSL::Timestamp::Response::GRANTED_WITH_MODS ].include?(tsr.status)

      token_info = tsr.token_info
      return nil unless token_info&.gen_time

      tsq = OpenSSL::Timestamp::Request.new
      tsq.algorithm = "SHA256"
      tsq.message_imprint = raw_digest

      store = OpenSSL::X509::Store.new
      trust_anchors.each { |cert| store.add_cert(cert) }
      store.time = token_info.gen_time

      tsr.verify(tsq, store, [])

      token_info.gen_time.utc
    rescue OpenSSL::Timestamp::TimestampError, OpenSSL::ASN1::ASN1Error, OpenSSL::X509::StoreError
      nil
    end

    def initialize(url:, timeout: 15)
      @url = url
      @timeout = timeout
    end

    def timestamp_digest(sha256_hex)
      raw_digest = [ sha256_hex.to_s ].pack("H*")
      raise TsaError, "Invalid SHA-256 hex digest" unless raw_digest.bytesize == 32

      nonce = OpenSSL::BN.rand(64)
      tsq = OpenSSL::Timestamp::Request.new
      tsq.algorithm = "SHA256"
      tsq.message_imprint = raw_digest
      tsq.nonce = nonce
      tsq.cert_requested = true

      response_body = post_query(tsq.to_der)
      tsr = OpenSSL::Timestamp::Response.new(response_body)

      unless [ OpenSSL::Timestamp::Response::GRANTED, OpenSSL::Timestamp::Response::GRANTED_WITH_MODS ].include?(tsr.status)
        raise TsaError, "TSA rejected timestamp request (status=#{tsr.status}, text=#{tsr.status_text.inspect})"
      end

      token_info = tsr.token_info
      if token_info.nil? || token_info.message_imprint != raw_digest
        raise TsaError, "TSA response digest did not match submitted SHA-256 digest"
      end

      if token_info.nonce.nil? || token_info.nonce != nonce
        raise TsaError, "TSA response nonce mismatch"
      end

      trust_anchors = DottedLine.configuration.resolved_tsa_trust_anchors
      if trust_anchors.any?
        store = OpenSSL::X509::Store.new
        trust_anchors.each { |cert| store.add_cert(cert) }
        store.time = token_info.gen_time if token_info.gen_time
        begin
          tsr.verify(tsq, store, [])
        rescue OpenSSL::Timestamp::TimestampError, OpenSSL::X509::StoreError => e
          raise TsaError, "TSA response failed trust verification: #{e.message}"
        end
      end

      tsr.to_der.b
    end

    private

    def post_query(der_body)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = timeout
      http.read_timeout = timeout

      request = Net::HTTP::Post.new(uri.request_uri)
      request["Content-Type"] = "application/timestamp-query"
      request["Accept"] = "application/timestamp-reply"
      request.body = der_body

      response = http.request(request)
      unless response.is_a?(Net::HTTPSuccess)
        raise TsaError, "TSA HTTP error: #{response.code} #{response.message}"
      end

      response.body
    end
  end
end
