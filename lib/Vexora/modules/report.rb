# frozen_string_literal: true

require "Vexora/modules/report/runner"

module Vexora
  module Modules
    # Report aggregation module.
    class Report < Vexora::Module
      describe "report",
               "Run every other module against a target and aggregate the results.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "SKIP", description: "Comma-separated module names to skip", default: ""
      option "ONLY", description: "Comma-separated module names to run (empty = all)", default: ""

      def run
        Vexora::Report::Runner.new(
          target: self["TARGET"],
          skip: self["SKIP"].to_s,
          only: self["ONLY"].to_s
        ).run
      end
    end
  end
end
