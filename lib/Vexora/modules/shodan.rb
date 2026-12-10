# frozen_string_literal: true

require "Vexora/modules/shodan/scanner"

module Vexora
  module Modules
    # Shodan host intelligence module.
    class Shodan < Vexora::Module
      describe "shodan",
               "Look up a host on Shodan for open ports, banners and known vulnerabilities.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Host, IP or URL to look up", required: true
      option "API_KEY", description: "Shodan API key (defaults to SHODAN_API_KEY)", default: nil

      def run
        result = Vexora::Shodan::Scanner.new(
          self["TARGET"],
          api_key: blank_to_nil(self["API_KEY"])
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
