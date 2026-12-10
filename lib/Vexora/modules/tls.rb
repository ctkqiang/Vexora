# frozen_string_literal: true

require "Vexora/modules/tls/scanner"

module Vexora
  module Modules
    # TLS certificate inspection module.
    class Tls < Vexora::Module
      describe "tls",
               "Inspect the TLS certificate, protocol and cipher of a host.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL or host to inspect", required: true
      option "PORT", description: "Override the TLS port (defaults to 443)", default: nil
      option "TIMEOUT", description: "Connection timeout in seconds", default: 10

      def run
        result = Vexora::Tls::Scanner.new(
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
