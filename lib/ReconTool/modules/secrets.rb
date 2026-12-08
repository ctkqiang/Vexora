# frozen_string_literal: true

require "ReconTool/modules/secrets/scanner"

module ReconTool
  module Modules
    # Secrets reconnaissance module.
    #
    # Scans a target page (and its same-origin linked scripts) for exposed
    # secrets and credentials. Matched values are redacted in the output.
    class Secrets < ReconTool::Module
      describe "secrets",
               "Scan a target page and its same-origin scripts for exposed secrets and credentials.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true

      option "MAX_REDIRECTS",
             description: "Maximum number of redirects to follow",
             default: 5

      option "SCAN_SCRIPTS",
             description: "Fetch and scan same-origin linked scripts (true/false)",
             default: true

      option "MAX_SCRIPTS",
             description: "Maximum number of same-origin scripts to fetch",
             default: 25

      def run
        scanner = ReconTool::Secrets::Scanner.new(
          self["TARGET"],
          max_redirects: self["MAX_REDIRECTS"].to_i,
          max_scripts: self["MAX_SCRIPTS"].to_i,
          scan_scripts: truthy?(self["SCAN_SCRIPTS"])
        )

        result = scanner.scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end

      private

      def truthy?(value)
        %w[1 true yes y on].include?(value.to_s.strip.downcase)
      end
    end
  end
end
