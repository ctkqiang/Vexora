# frozen_string_literal: true

require "openssl"
require "socket"
require "uri"

require "Vexora/http"

module Vexora
  module TlsDeep
    # Enumerates the TLS protocol versions a host accepts.
    class Scanner
      MITRE = ["T1595.002"].freeze
      WEAK = %w[SSLv3 TLSv1.0 TLSv1.1].freeze

      PROTOCOLS = [
        ["SSLv3", :SSL3_VERSION],
        ["TLSv1.0", :TLS1_VERSION],
        ["TLSv1.1", :TLS1_1_VERSION],
        ["TLSv1.2", :TLS1_2_VERSION],
        ["TLSv1.3", :TLS1_3_VERSION]
      ].freeze

      def initialize(url, port: nil, timeout: 5)
        @raw = url.to_s
        @uri = URI.parse(Vexora::HTTP.normalize(url))
        @host = @uri.host
        @port = port || (@uri.scheme == "http" ? 80 : 443)
        @timeout = timeout
      end

      def scan
        supported = supported_protocols

        {
          url: @raw,
          host: @host,
          port: @port,
          protocols: supported,
          findings: findings(supported)
        }
      end

      private

      def supported_protocols
        PROTOCOLS.map do |name, constant|
          version = version_for(constant)
          name if version && accepts?(version)
        end.compact
      end

      def version_for(constant)
        OpenSSL::SSL.const_get(constant) if OpenSSL::SSL.const_defined?(constant)
      end

      def accepts?(version)
        context = OpenSSL::SSL::SSLContext.new
        context.min_version = version
        context.max_version = version
        context.verify_mode = OpenSSL::SSL::VERIFY_NONE

        tcp = Socket.tcp(@host, @port, connect_timeout: @timeout)
        ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
        ssl.sync_close = true
        ssl.connect
        true
      rescue StandardError
        false
      ensure
        begin
          ssl&.close
        rescue StandardError
          nil
        end
      end

      def findings(supported)
        (supported & WEAK).map do |protocol|
          {
            type: "weak_tls_protocol",
            category: "tls_deep",
            severity: "medium",
            protocol: protocol,
            description: "Deprecated TLS protocol accepted: #{protocol}",
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end
      end
    end
  end
end
