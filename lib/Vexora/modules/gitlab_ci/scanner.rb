# frozen_string_literal: true

require "yaml"

require "Vexora/http"
require "Vexora/probe"

module Vexora
  module GitlabCi
    # Locates an exposed .gitlab-ci.yml and summarises the pipeline it describes.
    class Scanner
      MITRE = %w[T1552.001 T1213].freeze

      PATHS = %w[/.gitlab-ci.yml /.gitlab-ci.yaml].freeze
      RESERVED = %w[
        stages variables include image services before_script after_script
        cache default workflow pages spec needs
      ].freeze
      VARIABLE = /\$\{?([A-Z][A-Z0-9_]{2,})\}?/.freeze
      JOB_LINE = /^([A-Za-z0-9_][A-Za-z0-9_.-]*):\s*$/.freeze
      MAX = 50

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        results = Vexora::Probe.paths(@base, PATHS, http: @http, timeout: @timeout, statuses: [200])
        findings = results.map { |result| finding(result) }.compact

        {
          url: @base,
          probed: PATHS.size,
          exposed: !findings.empty?,
          findings: findings
        }
      end

      private

      def finding(result)
        body = result[:body].to_s
        return nil if body.strip.empty? || body.lstrip.start_with?("<")

        config = parse(body)

        {
          type: "gitlab_ci_exposed",
          category: "gitlab_ci",
          severity: "medium",
          path: result[:path],
          url: result[:url],
          parsed: config.is_a?(Hash),
          jobs: jobs(config, body),
          stages: Array(config && config["stages"]),
          includes: includes(config),
          deploy_jobs: deploy_jobs(config),
          variables: variables(body),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def parse(body)
        YAML.safe_load(body)
      rescue Psych::Exception
        nil
      end

      def jobs(config, body)
        if config.is_a?(Hash)
          (config.keys - RESERVED).reject { |key| key.to_s.start_with?(".") }
        else
          body.scan(JOB_LINE).flatten - RESERVED
        end
      end

      def includes(config)
        return [] unless config.is_a?(Hash)

        Array(config["include"]).map { |entry| include_target(entry) }.compact
      end

      def include_target(entry)
        return entry unless entry.is_a?(Hash)

        entry["local"] || entry["project"] || entry["template"]
      end

      def deploy_jobs(config)
        return [] unless config.is_a?(Hash)

        config.select do |key, value|
          !RESERVED.include?(key) && value.is_a?(Hash) && value.key?("environment")
        end.keys
      end

      def variables(body)
        body.scan(VARIABLE).flatten.uniq.first(MAX)
      end
    end
  end
end
