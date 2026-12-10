# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Jenkins
    # Fingerprints Jenkins from headers and the landing page, then probes the
    # API, login, manage and script-console endpoints for anonymous access.
    class Scanner
      MITRE = ["T1592.002", "T1596"].freeze
      BODY_MARKERS = [/Jenkins/i, /X-Jenkins/i].freeze
      PROBES = {
        api: "/api/json",
        login: "/login",
        manage: "/manage",
        script: "/script"
      }.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10, max_redirects: 5)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @max_redirects = max_redirects
      end

      def scan
        response, final_url = @http.fetch(@url, max_redirects: @max_redirects)
        return { url: @url, error: "Failed to retrieve page" } unless response

        headers = response.each_header.to_h
        body = response.body.to_s.dup.force_encoding("UTF-8")
        detected = jenkins_detected?(headers, body)
        probes = probe_surfaces
        findings = build_findings(headers, detected, probes)

        {
          url: @url,
          final_url: final_url,
          status_code: response.code.to_i,
          jenkins: detected,
          version: headers["x-jenkins"],
          endpoints: probes.transform_values { |probe| probe[:status] },
          jobs: probes[:api][:jobs],
          findings: findings,
          summary: summarize(findings)
        }
      end

      private

      def jenkins_detected?(headers, body)
        headers.key?("x-jenkins") ||
          headers.key?("x-instance-identity") ||
          BODY_MARKERS.any? { |marker| body.match?(marker) } ||
          headers["x-powered-by"].to_s.match?(/jenkins/i)
      end

      def probe_surfaces
        PROBES.each_with_object({}) do |(name, path), probes|
          probes[name] = probe(path, name)
        end
      end

      def probe(path, name)
        target = Vexora::HTTP.join(@url, path)
        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return { status: nil, body: "" } unless response

        body = response.body.to_s.dup.force_encoding("UTF-8")
        result = { status: response.code.to_i, body: body }

        if name == :api && result[:status] == 200
          parsed = parse_json(body)
          result[:jobs] = parsed.is_a?(Hash) ? Array(parsed["jobs"]).map { |job| job_entry(job) } : []
        end

        result
      end

      def job_entry(job)
        {
          name: job["name"],
          url: job["url"],
          color: job["color"]
        }
      end

      def parse_json(body)
        return nil if body.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def build_findings(headers, detected, probes)
        findings = []

        if detected
          findings << finding("jenkins_detected", "low", "Jenkins was detected on the target")
        end

        if headers["x-jenkins"]
          findings << finding("jenkins_version_disclosed", "low",
                              "Jenkins version #{headers['x-jenkins']} is disclosed")
        end

        if probes[:api][:status] == 200 && probes[:api].key?(:jobs)
          findings << finding("jenkins_unauthenticated_api", "medium",
                              "The Jenkins API answers without authentication")
        end

        if manage_exposed?(probes[:manage])
          findings << finding("jenkins_manage_exposed", "high",
                              "The Jenkins management UI answers without authentication")
        end

        if script_console_exposed?(probes[:script])
          findings << finding("jenkins_script_console_exposed", "high",
                              "The Jenkins script console answers without authentication")
        end

        findings
      end

      def manage_exposed?(probe)
        probe[:status] == 200 && probe[:body].match?(/Manage Jenkins/i)
      end

      def script_console_exposed?(probe)
        probe[:status] == 200 && probe[:body].match?(/Script Console|Groovy/i)
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "jenkins",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def summarize(findings)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        { total: findings.size, by_severity: by_severity }
      end
    end
  end
end
