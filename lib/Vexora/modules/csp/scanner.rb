# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module Csp
    # Parses the Content-Security-Policy header and reports unsafe directives
    # and commonly missing hardening directives.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze

      SCRIPT_DIRECTIVES = %w[script-src script-src-elem default-src].freeze
      RECOMMENDED = %w[object-src base-uri frame-ancestors].freeze

      def analyze(response, _resources)
        policy = response["content-security-policy"].to_s
        report_only = response["content-security-policy-report-only"].to_s

        findings = policy_findings(policy, report_only)

        {
          url: @url,
          status_code: response.code.to_i,
          directives: directives_of(policy),
          report_only: !report_only.empty?,
          findings: findings
        }
      end

      private

      def policy_findings(policy, report_only)
        return [finding("missing_csp", "medium", "No Content-Security-Policy header is present")] if policy.empty?

        directives = directives_of(policy)
        findings = unsafe_findings(directives)
        unless report_only.empty?
          findings << finding("csp_report_only", "low", "Only a report-only policy is set (not enforced)")
        end
        RECOMMENDED.each do |directive|
          next if directives.key?(directive)

          findings << finding("csp_missing_#{directive.tr("-", "_")}", "low", "CSP does not set #{directive}")
        end
        findings
      end

      def directives_of(policy)
        policy.split(";").each_with_object({}) do |part, acc|
          tokens = part.strip.split(/\s+/)
          next if tokens.empty?

          acc[tokens.shift.downcase] = tokens
        end
      end

      def unsafe_findings(directives)
        findings = []
        SCRIPT_DIRECTIVES.each do |directive|
          values = directives[directive]
          next unless values

          if values.include?("'unsafe-inline'") || values.include?("'unsafe-eval'")
            findings << finding("csp_unsafe", "medium", "#{directive} allows 'unsafe-inline' / 'unsafe-eval'")
          end
          findings << finding("csp_wildcard", "medium", "#{directive} allows the * wildcard") if values.include?("*")
        end
        findings
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "csp",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
