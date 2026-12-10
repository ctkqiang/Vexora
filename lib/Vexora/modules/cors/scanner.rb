# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module Cors
    # Flags wildcard, null and reflected-origin CORS policies.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze
      PROBE_ORIGIN = "https://recon-tool-canary.example"

      def analyze(response, _resources)
        headers = response.each_header.to_h

        findings = header_findings(headers)
        reflection = reflection_probe
        findings << reflection if reflection

        {
          url: @url,
          status_code: response.code.to_i,
          findings: findings
        }
      end

      private

      def header_findings(headers)
        allow = headers["access-control-allow-origin"]
        return [] unless allow

        credentials = credentials?(headers)
        return [] unless allow == "*" || allow.casecmp("null").zero?

        if allow == "*"
          [finding("cors_wildcard", credentials ? "high" : "low", wildcard_description(credentials))]
        else
          [finding("cors_null_origin", "medium", "The 'null' origin is allowed")]
        end
      end

      def reflection_probe
        probe = Vexora::HTTP.request(@url, headers: { "Origin" => PROBE_ORIGIN })
        return nil unless probe

        allow = probe["access-control-allow-origin"].to_s
        return nil unless allow == PROBE_ORIGIN

        severity = credentials?(probe) ? "high" : "medium"
        finding("cors_reflected_origin", severity, "The request Origin is reflected in Access-Control-Allow-Origin")
      end

      def credentials?(headers)
        headers["access-control-allow-credentials"].to_s.casecmp("true").zero?
      end

      def wildcard_description(credentials)
        if credentials
          "Wildcard origin combined with Access-Control-Allow-Credentials"
        else
          "Any origin may read the response (Access-Control-Allow-Origin: *)"
        end
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "cors",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
