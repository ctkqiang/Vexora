# frozen_string_literal: true

require "Vexora/run_all/runner"

module Vexora
  module Modules
    # Run-all aggregation module.
    #
    # Runs every other module against the target, prints progress to the
    # console and writes a verbose log to out/{timestamp}_{target}.log.
    class All < Vexora::Module
      describe "all",
               "Run every module and write a verbose log to out/{timestamp}_{target}.log.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "SKIP",
             description: "Comma-separated module names to skip",
             default: "report"

      option "ONLY",
             description: "Comma-separated module names to run (empty = all)",
             default: ""

      option "OUTPUT_DIR",
             description: "Directory for the verbose log",
             default: "out"

      def run
        Vexora::RunAll::Runner.new(
          target: self["TARGET"],
          skip: self["SKIP"].to_s,
          only: self["ONLY"].to_s,
          output_dir: self["OUTPUT_DIR"].to_s
        ).run
      end
    end
  end
end
