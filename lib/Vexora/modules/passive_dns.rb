# frozen_string_literal: true

require "Vexora/modules/passive_dns/scanner"

module Vexora
  module Modules
    # Passive DNS lookup module.
    class PassiveDns < Vexora::Module
      describe "passive_dns",
               "Look up hostnames for a domain through a passive DNS source.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to query", required: true
      option "API_KEY", description: "Optional API key for the passive DNS provider", default: nil
      option "LIMIT", description: "Maximum number of hostnames to return", default: 200

      def run
        result = Vexora::PassiveDns::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          api_key: blank_to_nil(self["API_KEY"]),
          limit: self["LIMIT"].to_i
        ).scan
        result
      end

      private

      def blank_to_nil(value)
        value.to_s.strip.empty? ? nil : value.to_s
      end
    end
  end
end
