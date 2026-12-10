# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module Crossdomain
    # Fetches the two legacy cross-domain policy documents and reports
    # wildcard grants that let any origin read responses from the host.
    class Scanner
      MITRE = ["T1595.002"].freeze

      POLICIES = {
        "/crossdomain.xml" => "flash_crossdomain",
        "/clientaccesspolicy.xml" => "silverlight_client_access"
      }.freeze

      ALLOW_FROM = /<allow-access-from\b[^>]*\bdomain\s*=\s*["']([^"']+)["'][^>]*>/i.freeze
      ALLOW_HEADERS = /<allow-http-request-headers-from\b[^>]*\bdomain\s*=\s*["']([^"']+)["'][^>]*>/i.freeze
      DOMAIN_URI = /<domain\b[^>]*\buri\s*=\s*["']([^"']+)["'][^>]*>/i.freeze
      INSECURE_TRANSPORT = /\bsecure\s*=\s*["']false["']/i.freeze
      POLICY_ROOT = /<(?:cross-domain-policy|access-policy)\b/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        policies = POLICIES.map { |path, type| fetch_policy(path, type) }.compact
        findings = policies.flat_map { |policy| findings_for(policy) }

        {
          url: @base,
          probed: POLICIES.size,
          policies: policies.map { |policy| policy.reject { |key, _value| key == :body } },
          findings: findings,
          summary: summarize(findings)
        }
      end

      private

      def fetch_policy(path, type)
        target = Vexora::HTTP.join(@base, path)
        return nil unless target

        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response && response.code.to_i == 200

        body = response.body.to_s
        return nil if body.strip.empty?
        return nil unless body.match?(POLICY_ROOT)

        domains = allowed_domains(body)
        uris = domain_uris(body)

        {
          path: path,
          type: type,
          status: response.code.to_i,
          bytes: body.bytesize,
          allowed_domains: domains,
          domain_uris: uris,
          headers_from: headers_from(body),
          wildcard: (domains + uris).include?("*"),
          insecure_transport: body.match?(INSECURE_TRANSPORT),
          body: body
        }
      end

      def allowed_domains(body)
        body.scan(ALLOW_FROM).flatten.map(&:strip).uniq
      end

      def domain_uris(body)
        body.scan(DOMAIN_URI).flatten.map(&:strip).uniq
      end

      def headers_from(body)
        body.scan(ALLOW_HEADERS).flatten.map(&:strip).uniq
      end

      def findings_for(policy)
        findings = [policy_finding(policy)]

        if policy[:insecure_transport]
          findings << {
            type: "crossdomain_insecure_transport",
            category: "crossdomain",
            severity: "medium",
            path: policy[:path],
            description: "Cross-domain policy allows non-TLS origins (secure=\"false\")",
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end

        findings
      end

      def policy_finding(policy)
        if policy[:wildcard]
          {
            type: "#{policy[:type]}_wildcard",
            category: "crossdomain",
            severity: "high",
            path: policy[:path],
            description: "Cross-domain policy grants any origin (*) access to responses from this host",
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        else
          {
            type: "#{policy[:type]}_exposed",
            category: "crossdomain",
            severity: "low",
            path: policy[:path],
            description: "Cross-domain policy is exposed; review the allowed origins",
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end
      end

      def summarize(findings)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        { total: findings.size, by_severity: by_severity }
      end
    end
  end
end
