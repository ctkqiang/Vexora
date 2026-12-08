# frozen_string_literal: true

require "ReconTool/http"

module ReconTool
  module Report
    # Runs the registered modules against a target and aggregates their output.
    class Runner
      SELF = "report"

      def initialize(target:, red_team_note:, skip: "", only: "")
        @target = target.to_s
        @red_team_note = red_team_note.to_s
        @skip = list(skip)
        @only = list(only)
      end

      def run
        results = {}

        modules_to_run.each do |klass|
          results[klass.module_name] = run_module(klass)
        end

        {
          target: @target,
          red_team_note: @red_team_note,
          modules_run: results.size,
          modules_with_findings: results.count { |_name, result| findings?(result) },
          results: results
        }
      end

      private

      def modules_to_run
        ReconTool::Registry.modules.select { |klass| include?(klass.module_name) }
      end

      def include?(name)
        return false if name == SELF || @skip.include?(name)
        return true if @only.empty?

        @only.include?(name)
      end

      def run_module(klass)
        mod = klass.new
        mod.set("TARGET", @target) if mod.class.option_definitions.key?("TARGET")
        mod.set("RED_TEAM_NOTE", @red_team_note) if mod.class.option_definitions.key?("RED_TEAM_NOTE")
        mod.run
      rescue StandardError => e
        { error: e.message }
      end

      def findings?(result)
        return false unless result.is_a?(Hash)

        value = result[:findings]
        value.is_a?(Array) ? !value.empty? : !value.nil?
      end

      def list(value)
        value.to_s.split(",").map { |entry| entry.strip.downcase }.reject(&:empty?)
      end
    end
  end
end
