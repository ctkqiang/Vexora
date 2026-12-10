# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module WafCdn
    # Detects WAF / CDN / caching layers from response headers and cookies.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002", "T1596.004"].freeze

      HEADER_SIGNATURES = [
        { vendor: "Cloudflare", type: "cdn", header: "cf-ray" },
        { vendor: "Cloudflare", type: "waf", header: "cf-mitigated" },
        { vendor: "Akamai", type: "cdn", header: "akamai-grn" },
        { vendor: "Akamai", type: "cdn", header: "x-akamai-transformed" },
        { vendor: "Amazon CloudFront", type: "cdn", header: "x-amz-cf-id" },
        { vendor: "Amazon CloudFront", type: "cdn", header: "x-amz-cf-pop" },
        { vendor: "Fastly", type: "cdn", header: "x-fastly-request-id" },
        { vendor: "Fastly", type: "cdn", header: "fastly-io-info" },
        { vendor: "Sucuri", type: "waf", header: "x-sucuri-id" },
        { vendor: "Imperva", type: "waf", header: "x-iinfo" },
        { vendor: "Azure Front Door", type: "cdn", header: "x-azure-ref" },
        { vendor: "F5 BIG-IP", type: "waf", header: "x-wa-info" },
        { vendor: "Varnish", type: "cache", header: "x-varnish" },
        { vendor: "Google Cloud CDN", type: "cdn", header: "x-goog-generation" },
        { vendor: "Drupal Boost", type: "cache", header: "x-drupal-cache" }
      ].freeze

      SERVER_SIGNATURES = [
        { vendor: "Cloudflare", pattern: /cloudflare/i },
        { vendor: "Sucuri", pattern: /sucuri/i },
        { vendor: "Akamai", pattern: /akamai/i },
        { vendor: "AmazonS3", pattern: /amazons3/i },
        { vendor: "nginx", pattern: /nginx/i },
        { vendor: "Apache", pattern: /apache/i },
        { vendor: "Microsoft-IIS", pattern: /iis/i },
        { vendor: "OpenResty", pattern: /openresty/i }
      ].freeze

      COOKIE_SIGNATURES = [
        { vendor: "Cloudflare", pattern: /\A__cf/ },
        { vendor: "Imperva", pattern: /\A(?:incap_ses|visid_incap)/ },
        { vendor: "F5 BIG-IP", pattern: /\ABIGipServer/ },
        { vendor: "Barracuda", pattern: /\Abarra_counter_session/ },
        { vendor: "Citrix NetScaler", pattern: /\A(?:citrix_ns_id|NSC_)/ }
      ].freeze

      def analyze(response, _resources)
        headers = response.each_header.to_h
        cookies = (response.get_fields("set-cookie") || []).map { |value| value.split("=", 2).first.to_s }

        findings = header_findings(headers) + server_findings(headers) + cookie_findings(cookies)

        {
          url: @url,
          status_code: response.code.to_i,
          detected: !findings.empty?,
          findings: dedupe(findings)
        }
      end

      private

      def header_findings(headers)
        HEADER_SIGNATURES.map do |signature|
          next nil unless headers.key?(signature[:header])

          finding(signature[:vendor], signature[:type], "#{signature[:header]}: #{headers[signature[:header]]}")
        end.compact
      end

      def server_findings(headers)
        server = headers["server"].to_s
        return [] if server.empty?

        SERVER_SIGNATURES.map do |signature|
          next nil unless server.match?(signature[:pattern])

          finding(signature[:vendor], "server", "server: #{server}")
        end.compact
      end

      def cookie_findings(cookies)
        COOKIE_SIGNATURES.flat_map do |signature|
          cookies.select { |name| name.match?(signature[:pattern]) }
                 .map { |name| finding(signature[:vendor], "cookie", "cookie: #{name}") }
        end
      end

      def finding(vendor, type, evidence)
        {
          type: type,
          category: "waf_cdn",
          vendor: vendor,
          evidence: evidence.to_s[0, 120],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def dedupe(findings)
        findings.uniq { |finding| [finding[:vendor], finding[:type]] }
      end
    end
  end
end
