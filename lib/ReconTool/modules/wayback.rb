# frozen_string_literal: true

require "ReconTool/modules/wayback/scanner"

module ReconTool
  module Modules
    # Wayback Machine URL harvesting module.
    class Wayback < ReconTool::Module
      describe "wayback",
               "Harvest historical URLs from the Wayback Machine CDX API.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to query", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "LIMIT", description: "Maximum number of URLs to return", default: 200

      def run
        result = ReconTool::Wayback::Scanner.new(
          ReconTool::HTTP.host(self["TARGET"]),
          limit: self["LIMIT"].to_i
        ).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
