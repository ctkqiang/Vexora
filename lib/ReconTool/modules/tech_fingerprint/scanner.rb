# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module TechFingerprint
    # Identifies server software, frameworks, CMSes and JS libraries from
    # response headers and page markup.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1592.002"].freeze

      HEADER_SIGNATURES = [
        { header: "server", type: "server", label: "Server" },
        { header: "x-powered-by", type: "framework", label: "X-Powered-By" },
        { header: "x-aspnet-version", type: "framework", label: "ASP.NET" },
        { header: "x-generator", type: "cms", label: "Generator" },
        { header: "x-drupal-cache", type: "cms", label: "Drupal" },
        { header: "x-shopify-stage", type: "platform", label: "Shopify" },
        { header: "x-vercel-id", type: "platform", label: "Vercel" },
        { header: "x-nextjs-cache", type: "framework", label: "Next.js" }
      ].freeze

      BODY_SIGNATURES = [
        { type: "cms", label: "WordPress", pattern: %r{/wp-(?:content|includes)/}i },
        { type: "cms", label: "Drupal", pattern: %r{Drupal\.settings|sites/(?:all|default)/files}i },
        { type: "cms", label: "Joomla", pattern: %r{/media/jui/|com_content}i },
        { type: "framework", label: "React", pattern: /data-reactroot|__REACT_DEVTOOLS|react(?:-dom)?[.-]/i },
        { type: "framework", label: "Angular", pattern: /ng-version|ng-app|angular[.-]/i },
        { type: "framework", label: "Vue.js", pattern: /data-v-[0-9a-f]{8}|vue(?:\.runtime)?[.-]/i },
        { type: "framework", label: "Next.js", pattern: %r{__NEXT_DATA__|/_next/}i },
        { type: "framework", label: "Nuxt", pattern: %r{__NUXT__|/_nuxt/}i },
        { type: "library", label: "jQuery", pattern: /jquery[.-]?([0-9]+\.[0-9]+\.[0-9]+)?(?:\.min)?\.js/i },
        { type: "library", label: "Bootstrap", pattern: /bootstrap[.-]?([0-9.]+)?(?:\.min)?\.(?:js|css)/i },
        { type: "library", label: "Modernizr", pattern: /modernizr[.-]?([0-9.]+)?(?:\.min)?\.js/i },
        { type: "analytics", label: "Google Analytics", pattern: /google-analytics\.com|googletagmanager\.com/i }
      ].freeze

      GENERATOR = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.freeze

      def analyze(response, resources)
        headers = response.each_header.to_h
        body = resources.first[:content]

        findings = header_findings(headers) + body_findings(body) + generator_findings(body)

        {
          url: @url,
          status_code: response.code.to_i,
          technologies: findings.size,
          findings: dedupe(findings)
        }
      end

      private

      def header_findings(headers)
        HEADER_SIGNATURES.map do |signature|
          value = headers[signature[:header]]
          next nil unless value

          fingerprint(signature[:type], signature[:label], "#{signature[:header]}: #{value}")
        end.compact
      end

      def body_findings(body)
        BODY_SIGNATURES.map do |signature|
          match = body[signature[:pattern]]
          next nil unless match

          fingerprint(signature[:type], signature[:label], match)
        end.compact
      end

      def generator_findings(body)
        value = body[GENERATOR, 1]
        return [] unless value

        [fingerprint("cms", "Generator meta", value)]
      end

      def fingerprint(type, label, evidence)
        {
          type: type,
          category: "fingerprint",
          label: label,
          evidence: evidence.to_s[0, 120],
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      def dedupe(findings)
        findings.uniq { |finding| [finding[:type], finding[:label], finding[:evidence]] }
      end
    end
  end
end
