# frozen_string_literal: true

require "Vexora/modules/wayback/scanner"

module Vexora
  module Modules
    # Wayback Machine URL harvesting module.
    class Wayback < Vexora::Module
      describe "wayback",
               "Harvest historical URLs from the Wayback Machine CDX API.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to query", required: true
      option "LIMIT", description: "Maximum number of URLs to return", default: 200

      def run
        result = Vexora::Wayback::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          limit: self["LIMIT"].to_i
        ).scan
        result
      end
    end
  end
end
