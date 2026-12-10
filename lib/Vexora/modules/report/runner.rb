# frozen_string_literal: true

require "Vexora/http"
require "Vexora/mitre"

module Vexora
  module Report
    # Runs the registered modules against a target and aggregates their output.
    class Runner
      AGGREGATORS = %w[report all].freeze

      def initialize(target:, skip: "", only: "")
        @target = target.to_s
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
          mitre: Vexora::Mitre.for_module("report"),
          modules_run: results.size,
          modules_with_findings: results.count { |_name, result| findings?(result) },
          results: results
        }
      end

      private

      def modules_to_run
        Vexora::Registry.modules.select { |klass| include?(klass.module_name) }
      end

      def include?(name)
        return false if AGGREGATORS.include?(name) || @skip.include?(name)
        return true if @only.empty?

        @only.include?(name)
      end

      def run_module(klass)
        mod = klass.new
        mod.set("TARGET", @target) if mod.class.option_definitions.key?("TARGET")
        Vexora::Mitre.attach(mod.run, klass.module_name)
      rescue StandardError => e
        Vexora::Mitre.attach({ error: e.message }, klass.module_name)
      end

      def findings?(result)
        return false unless result.is_a?(Hash)

        value = result[:findings]
        return !value.empty? if value.is_a?(Array) || value.is_a?(Hash)

        !value.nil?
      end

      def list(value)
        value.to_s.split(",").map { |entry| entry.strip.downcase }.reject(&:empty?)
      end
    end
  end
end
