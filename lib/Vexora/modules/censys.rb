# frozen_string_literal: true

require "Vexora/modules/censys/scanner"

module Vexora
  module Modules
    # Censys host intelligence module.
    class Censys < Vexora::Module
      describe "censys",
               "Look up a host on Censys for exposed services and certificates.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Host, IP or URL to look up", required: true
      option "API_ID", description: "Censys API ID (defaults to CENSYS_API_ID)", default: nil
      option "API_SECRET", description: "Censys API secret (defaults to CENSYS_API_SECRET)", default: nil

      def run
        result = Vexora::Censys::Scanner.new(
          self["TARGET"],
          api_id: blank_to_nil(self["API_ID"]),
          api_secret: blank_to_nil(self["API_SECRET"])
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
