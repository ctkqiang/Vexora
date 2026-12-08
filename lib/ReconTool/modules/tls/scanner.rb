# frozen_string_literal: true

require "openssl"
require "socket"
require "time"
require "uri"

require "ReconTool/http"

module ReconTool
  module Tls
    # Connects to a host and describes its TLS certificate and handshake.
    class Scanner
      MITRE = ["T1592.002"].freeze
      EXPIRING_SOON_DAYS = 30
      WEAK_PROTOCOLS = ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"].freeze

      def initialize(url, port: nil, timeout: 10)
        @raw = url.to_s
        @uri = URI.parse(ReconTool::HTTP.normalize(url))
        @host = @uri.host
        @port = port || (@uri.scheme == "http" ? 80 : 443)
        @timeout = timeout
      end

      def scan
        ssl = connect
        return { url: @raw, error: "TLS handshake failed for #{@host}:#{@port}" } unless ssl

        begin
          describe(ssl)
        ensure
          close(ssl)
        end
      rescue StandardError => e
        { url: @raw, error: "TLS connection failed: #{e.message}" }
      end

      private

      def connect
        tcp = Socket.tcp(@host, @port, connect_timeout: @timeout)

        context = OpenSSL::SSL::SSLContext.new
        context.verify_mode = OpenSSL::SSL::VERIFY_NONE

        ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
        ssl.hostname = @host if ssl.respond_to?(:hostname=)
        ssl.sync_close = true
        ssl.connect
        ssl
      rescue StandardError => e
        warn "TLS connection failed for #{@host}:#{@port} : #{e.message}"
        nil
      end

      def close(ssl)
        ssl.close
      rescue StandardError
        nil
      end

      def describe(ssl)
        cert = ssl.peer_cert
        now = Time.now

        {
          url: @raw,
          host: @host,
          port: @port,
          subject: cert.subject.to_s,
          issuer: cert.issuer.to_s,
          serial: cert.serial.to_s,
          not_before: cert.not_before.utc.iso8601,
          not_after: cert.not_after.utc.iso8601,
          expired: now > cert.not_after,
          not_yet_valid: now < cert.not_before,
          self_signed: cert.issuer == cert.subject,
          subject_alt_names: subject_alt_names(cert),
          protocol: ssl.ssl_version,
          cipher: ssl.cipher&.first,
          findings: findings(cert, ssl, now),
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      def subject_alt_names(cert)
        extension = cert.extensions.find { |ext| ext.oid == "subjectAltName" }
        return [] unless extension

        extension.value.split(",").map { |entry| entry.strip.sub(/\A\w+:/, "") }
      end

      def findings(cert, ssl, now)
        results = []

        results << finding("expired_certificate", "medium", "The TLS certificate has expired") if now > cert.not_after
        if now < cert.not_before
          results << finding("not_yet_valid_certificate", "low", "The TLS certificate is not yet valid")
        end
        if cert.issuer == cert.subject
          results << finding("self_signed_certificate", "medium", "The TLS certificate is self-signed")
        end
        if (cert.not_after - now) < (EXPIRING_SOON_DAYS * 86_400)
          results << finding("expiring_certificate", "low", "The TLS certificate expires within 30 days")
        end
        if WEAK_PROTOCOLS.include?(ssl.ssl_version)
          results << finding("weak_tls_protocol", "medium", "Deprecated TLS protocol negotiated: #{ssl.ssl_version}")
        end

        results
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "tls",
          severity: severity,
          description: description,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
