# frozen_string_literal: true

require "ReconTool/modules/report/runner"

module ReconTool
  module Modules
    # Report aggregation module.
    class Report < ReconTool::Module
      describe "report",
               "Run every other module against a target and aggregate the results.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "SKIP", description: "Comma-separated module names to skip", default: ""
      option "ONLY", description: "Comma-separated module names to run (empty = all)", default: ""

      def run
        ReconTool::Report::Runner.new(
          target: self["TARGET"],
          red_team_note: self["RED_TEAM_NOTE"].to_s.strip,
          skip: self["SKIP"].to_s,
          only: self["ONLY"].to_s
        ).run
      end
    end
  end
end
