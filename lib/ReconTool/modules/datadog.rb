# frozen_string_literal: true

require "ReconTool/modules/datadog/scanner"

module ReconTool
  module Modules
    # Datadog reconnaissance module.
    #
    # The module owns its own environment: every option it needs is declared
    # right here, so the console can `use datadog`, `set` the options and `run`.
    class Datadog < ReconTool::Module
      describe "datadog",
               "Detect Datadog client-side SDKs, intake endpoints and exposed client tokens.",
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

      def run
        scanner = ReconTool::Datadog::Scanner.new(self["TARGET"], max_redirects: self["MAX_REDIRECTS"].to_i)
        result = scanner.scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
