# frozen_string_literal: true

require "ReconTool/modules/subdomains/scanner"

module ReconTool
  module Modules
    # Subdomain enumeration module (certificate transparency).
    class Subdomains < ReconTool::Module
      describe "subdomains",
               "Enumerate subdomains from certificate transparency logs (crt.sh).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to enumerate", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "LIMIT", description: "Maximum number of subdomains to return", default: 200

      def run
        result = ReconTool::Subdomains::Scanner.new(
          ReconTool::HTTP.host(self["TARGET"]),
          limit: self["LIMIT"].to_i
        ).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
