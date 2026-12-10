# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module CacheHeaders
    # Reviews caching headers for weak cache policies and cache-poisoning
    # preconditions.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze

      def analyze(response, _resources)
        headers = response.each_header.to_h
        findings = findings_for(headers)

        {
          url: @url,
          status_code: response.code.to_i,
          cache_control: headers["cache-control"],
          findings: findings
        }
      end

      private

      def findings_for(headers)
        control = headers["cache-control"].to_s
        findings = []

        if control.empty?
          findings << finding("missing_cache_control", "low", "No Cache-Control header is present")
        elsif public_cache?(control) && headers.key?("set-cookie")
          findings << finding("public_cache_with_cookies", "medium",
                              "Response is publicly cacheable while setting cookies")
        end

        if headers.key?("access-control-allow-origin") && !headers.key?("vary")
          findings << finding("missing_vary", "low",
                              "CORS header present without Vary, so a shared cache may serve the wrong origin")
        end

        if headers["x-cache"].to_s.match?(/hit/i)
          findings << finding("cache_hit", "info", "X-Cache reports a cache HIT")
        end
        findings
      end

      def public_cache?(control)
        control.match?(/\bpublic\b/i) || (!control.match?(/\bprivate\b/i) && !control.match?(/no-store/i))
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "cache_headers",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
