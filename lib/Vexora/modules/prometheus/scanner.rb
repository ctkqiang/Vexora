# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Prometheus
    # Fingerprints Prometheus and probes its public API endpoints for version,
    # scrape configuration, targets and rules. Configuration secrets are not
    # printed; only job names and a boolean indicator are reported.
    class Scanner
      MITRE = %w[T1046 T1592.002 T1213].freeze
      MARKER = /Prometheus/i.freeze
      SECRET_KEY = /\b(?:password|bearer_token|api_key|authorization|client_secret|secret)\b\s*:/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        response, final_url = @http.fetch(@base, max_redirects: 3)
        status = response ? response.code.to_i : nil
        body = response ? response.body.to_s.dup.force_encoding("UTF-8") : ""
        markup_detected = body.match?(MARKER)

        build_probe = api_probe("/api/v1/status/buildinfo")
        config_probe = api_probe("/api/v1/status/config")
        targets_probe = api_probe("/api/v1/targets")
        rules_probe = api_probe("/api/v1/rules")

        build_data = build_probe[:data] || {}
        version = build_data["version"]
        detected = markup_detected || !build_probe[:data].nil? ||
                   !config_probe[:data].nil? || !targets_probe[:data].nil?

        config_yaml = (config_probe[:data] && config_probe[:data]["yaml"]).to_s
        config_jobs = config_yaml.scan(/job_name:\s*['"]?([^'"\s]+)/).flatten.uniq
        secrets_in_config = !config_yaml.empty? && config_yaml.match?(SECRET_KEY)

        targets = targets_probe[:data] && targets_probe[:data]["activeTargets"]
        active_target_count = targets.is_a?(Array) ? targets.size : nil
        target_jobs = targets.is_a?(Array) ? extract_target_jobs(targets) : []

        groups = rules_probe[:data] && rules_probe[:data]["groups"]
        rule_group_count = groups.is_a?(Array) ? groups.size : nil

        auth_required = [build_probe, config_probe, targets_probe, rules_probe].any? do |probe|
          [401, 403].include?(probe[:status])
        end

        findings = []
        if detected
          findings << finding("prometheus_detected", "low", "Prometheus detected", final_url: final_url)
        end
        if version
          findings << finding("prometheus_version_disclosed", "low",
                              "Prometheus version #{version} is disclosed via buildinfo", version: version)
        end
        unless config_yaml.empty?
          if secrets_in_config
            findings << finding("prometheus_config_secrets_exposed", "high",
                                "Prometheus /api/v1/status/config exposes scrape configuration " \
                                "containing credential-like keys",
                                config_bytes: config_yaml.bytesize, jobs: config_jobs,
                                secrets_in_config: true)
          else
            findings << finding("prometheus_config_exposed", "medium",
                                "Prometheus /api/v1/status/config exposes the scrape configuration",
                                config_bytes: config_yaml.bytesize, jobs: config_jobs,
                                secrets_in_config: false)
          end
        end
        if active_target_count
          findings << finding("prometheus_targets_exposed", "medium",
                              "Prometheus /api/v1/targets exposes #{active_target_count} active target(s)",
                              active_target_count: active_target_count, jobs: target_jobs)
        end
        if rule_group_count && rule_group_count.positive?
          findings << finding("prometheus_rules_exposed", "low",
                              "Prometheus /api/v1/rules exposes #{rule_group_count} rule group(s)",
                              rule_group_count: rule_group_count)
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          url: @base,
          final_url: final_url || @base,
          status_code: status,
          prometheus: detected,
          version: version,
          authentication_required: auth_required,
          config_jobs: config_jobs,
          secrets_in_config: secrets_in_config,
          active_target_count: active_target_count,
          rule_group_count: rule_group_count,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Prometheus probe failed: #{e.message}" }
      end

      private

      def api_probe(path)
        target = Vexora::HTTP.join(@base, path)
        response = target ? @http.request(target, open_timeout: @timeout, read_timeout: @timeout) : nil
        return { path: path, status: nil, data: nil } unless response

        status = response.code.to_i
        parsed = parse_json(response.body.to_s)
        data = nil
        if status == 200 && parsed.is_a?(Hash) && (parsed["status"] == "success" || parsed.key?("data"))
          data = parsed["data"]
        end
        { path: path, status: status, data: data }
      end

      def parse_json(body)
        return nil if body.strip.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def extract_target_jobs(targets)
        targets.first(100).map do |target|
          next nil unless target.is_a?(Hash)

          labels = target["labels"]
          labels.is_a?(Hash) ? labels["job"] : nil
        end.compact.uniq
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "prometheus",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
