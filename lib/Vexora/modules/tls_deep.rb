# frozen_string_literal: true

require "Vexora/modules/tls_deep/scanner"

module Vexora
  module Modules
    # Deep TLS protocol enumeration module.
    class TlsDeep < Vexora::Module
      describe "tls_deep",
               "Enumerate the TLS protocols a host accepts and flag deprecated versions.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target host or URL", required: true
      option "PORT", description: "Override the TLS port (defaults to 443)", default: nil
      option "TIMEOUT", description: "Connection timeout in seconds", default: 5

      def run
        result = Vexora::TlsDeep::Scanner.new(
          self["TARGET"],
          port: blank_to_nil(self["PORT"]),
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end

      private

      def blank_to_nil(value)
        value.to_s.strip.empty? ? nil : value.to_i
      end
    end
  end
end
