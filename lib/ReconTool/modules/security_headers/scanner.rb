# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module SecurityHeaders
    # Flags security headers that are missing or set to a weak value.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1592.002"].freeze

      CHECKS = [
        {
          header: "strict-transport-security",
          type: "hsts",
          name: "Strict-Transport-Security",
          severity: "medium",
          description: "Missing HSTS header; TLS downgrade / SSL-strip attacks are possible"
        },
        {
          header: "content-security-policy",
          type: "csp",
          name: "Content-Security-Policy",
          severity: "medium",
          description: "Missing CSP; no browser-side mitigation for XSS / content injection"
        },
        {
          header: "x-content-type-options",
          type: "x_content_type_options",
          name: "X-Content-Type-Options",
          severity: "low",
          description: "Missing X-Content-Type-Options; MIME-type sniffing is enabled"
        },
        {
          header: "x-frame-options",
          type: "x_frame_options",
          name: "X-Frame-Options",
          severity: "low",
          description: "Missing X-Frame-Options; the page may be framed (clickjacking)"
        },
        {
          header: "referrer-policy",
          type: "referrer_policy",
          name: "Referrer-Policy",
          severity: "low",
          description: "Missing Referrer-Policy; full URLs may leak to third parties"
        },
        {
          header: "permissions-policy",
          type: "permissions_policy",
          name: "Permissions-Policy",
          severity: "low",
          description: "Missing Permissions-Policy; browser features are not restricted"
        },
        {
          header: "cross-origin-opener-policy",
          type: "coop",
          name: "Cross-Origin-Opener-Policy",
          severity: "low",
          description: "Missing COOP; cross-origin window interactions are not isolated"
        },
        {
          header: "cross-origin-embedder-policy",
          type: "coep",
          name: "Cross-Origin-Embedder-Policy",
          severity: "low",
          description: "Missing COEP; cross-origin resources are not isolated"
        }
      ].freeze

      def analyze(response, _resources)
        headers = response.each_header.to_h

        findings = CHECKS.reject { |check| headers.key?(check[:header]) }.map { |check| finding_for(check) }
        findings.concat(weak_values(headers))

        {
          url: @url,
          status_code: response.code.to_i,
          findings: findings,
          summary: summarize(findings)
        }
      end

      private

      def finding_for(check)
        {
          type: check[:type],
          category: "headers",
          severity: check[:severity],
          description: check[:description],
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      def weak_values(headers)
        weak = []

        csp = headers["content-security-policy"].to_s
        if csp.include?("unsafe-inline") || csp.include?("unsafe-eval")
          weak << weak_finding("csp_weak", "Content-Security-Policy allows 'unsafe-inline' / 'unsafe-eval'")
        end

        weak << weak_finding("hsts_weak", "HSTS max-age is below the recommended 6 months") if weak_hsts?(headers)

        xfo = headers["x-frame-options"].to_s
        if xfo.casecmp("allowall").zero?
          weak << weak_finding("x_frame_options_weak", "X-Frame-Options is set to ALLOWALL")
        end

        weak
      end

      def weak_hsts?(headers)
        value = headers["strict-transport-security"].to_s
        return false unless value =~ /max-age=(\d+)/

        Regexp.last_match(1).to_i < 15_552_000
      end

      def weak_finding(type, description)
        {
          type: type,
          category: "headers",
          severity: "low",
          description: description,
          mitre: ReconTool::Mitre.techniques(MITRE)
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
