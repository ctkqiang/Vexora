# frozen_string_literal: true

require "fileutils"
require "json"
require "time"

require "Vexora/theme"
require "Vexora/mitre"

module Vexora
  module RunAll
    # Executes every registered module, streams progress to the console and
    # writes a verbose per-module log to out/{timestamp}_{target}.log.
    class Runner
      SELF = "all"
      DEFAULT_SKIP = ["report", SELF].freeze

      def initialize(target:, skip: "", only: "", output_dir: "out", modules: nil, io: $stdout, now: Time.now,
                     color: nil)
        @target = target.to_s
        @skip = (list(skip) + DEFAULT_SKIP).uniq
        @only = list(only)
        @output_dir = output_dir.to_s.empty? ? "out" : output_dir.to_s
        @modules = modules
        @io = io
        @now = now
        @theme = Vexora::Theme.new(color.nil? ? color_enabled? : color)
      end

      def run
        FileUtils.mkdir_p(@output_dir)
        log_path = File.join(@output_dir, "#{timestamp}_#{slug}.log")
        summary = nil

        File.open(log_path, "w") do |file|
          @file = file
          modules = selected_modules
          log "Vexora run-all"
          log "target: #{@target}"
          log "started: #{@now.utc.iso8601}"
          log "modules: #{modules.size}"
          log ""

          results = {}
          modules.each_with_index do |klass, index|
            name = klass.module_name
            @io.puts "  #{@theme.cyan("[#{index + 1}/#{modules.size}]")} #{@theme.bold(name)}"

            log "=" * 72
            log "module: #{name} (#{index + 1}/#{modules.size})"
            result = run_module(klass)
            results[name] = result
            status = status_for(result)
            log "status: #{status}"
            log "findings: #{finding_count(result)}"
            log JSON.pretty_generate(result)
            log ""

            summary_line = "         #{status} · #{finding_count(result)} findings"
            @io.puts(status == "ok" ? @theme.green(summary_line) : @theme.red(summary_line))
          end

          summary = summarize(results, log_path)
          log "=" * 72
          log "summary"
          log JSON.pretty_generate(summary)
        end

        @io.puts @theme.green("  log written to #{log_path}")
        summary
      end

      private

      def selected_modules
        modules = @modules || Vexora::Registry.modules
        modules = modules.reject { |klass| @skip.include?(klass.module_name.downcase) }
        modules = modules.select { |klass| @only.include?(klass.module_name.downcase) } unless @only.empty?
        modules.sort_by(&:module_name)
      end

      def run_module(klass)
        mod = klass.new
        mod.set("TARGET", @target) if mod.class.option_definitions.key?("TARGET")
        Vexora::Mitre.attach(mod.run, klass.module_name)
      rescue StandardError => e
        Vexora::Mitre.attach({ error: e.message }, klass.module_name)
      end

      def summarize(results, log_path)
        {
          target: @target,
          log_path: log_path,
          mitre: Vexora::Mitre.for_module("all"),
          modules_run: results.size,
          modules_with_findings: results.count { |_name, result| findings?(result) },
          modules: results.transform_values { |result| brief(result) }
        }
      end

      def brief(result)
        return { status: "error", error: result[:error] } if result.is_a?(Hash) && result[:error]

        { status: "ok", findings: finding_count(result) }
      end

      def status_for(result)
        result.is_a?(Hash) && result[:error] ? "error" : "ok"
      end

      def findings?(result)
        finding_count(result).positive?
      end

      def finding_count(result)
        return 0 unless result.is_a?(Hash)

        findings = result[:findings]
        return findings.size if findings.is_a?(Array)
        return findings.empty? ? 0 : 1 if findings.is_a?(Hash)

        0
      end

      def timestamp
        @now.utc.strftime("%Y%m%dT%H%M%SZ")
      end

      def slug
        value = @target.sub(%r{\Ahttps?://}i, "")
        value = value.gsub(/[^0-9A-Za-z._-]+/, "_").gsub(/\A_+|_+\z/, "")
        value = "target" if value.empty?
        value[0, 80]
      end

      def list(value)
        value.to_s.split(",").map { |entry| entry.strip.downcase }.reject(&:empty?)
      end

      def log(message)
        @file.puts(message)
        @file.flush
      end

      def color_enabled?
        return false if ENV["NO_COLOR"] && !ENV["NO_COLOR"].empty?

        @io.respond_to?(:tty?) && @io.tty?
      end
    end
  end
end
