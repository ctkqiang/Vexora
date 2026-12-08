# frozen_string_literal: true

require "ReconTool/modules/tls/scanner"

module ReconTool
  module Modules
    # TLS certificate inspection module.
    class Tls < ReconTool::Module
      describe "tls",
               "Inspect the TLS certificate, protocol and cipher of a host.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL or host to inspect", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "PORT", description: "Override the TLS port (defaults to 443)", default: nil
      option "TIMEOUT", description: "Connection timeout in seconds", default: 10

      def run
        result = ReconTool::Tls::Scanner.new(
          self["TARGET"],
          port: blank_to_nil(self["PORT"]),
          timeout: self["TIMEOUT"].to_i
        ).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end

      private

      def blank_to_nil(value)
        value.to_s.strip.empty? ? nil : value.to_i
      end
    end
  end
end
