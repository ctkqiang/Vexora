# frozen_string_literal: true

require "ReconTool/modules/favicon/scanner"

module ReconTool
  module Modules
    # Favicon fingerprinting module.
    class Favicon < ReconTool::Module
      describe "favicon",
               "Fetch the favicon and compute hashes (Shodan-style mmh3, MD5, SHA256) for pivoting.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "FAVICON_PATH", description: "Path to the favicon", default: "/favicon.ico"

      def run
        result = ReconTool::Favicon::Scanner.new(
          self["TARGET"],
          path: self["FAVICON_PATH"].to_s
        ).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
