# frozen_string_literal: true

require "json"
require "uri"

require "Vexora/http"

module Vexora
  module KeycloakVersion
    # Passively fingerprints Keycloak via its login/admin pages and OIDC
    # discovery document, extracts a disclosed version, and compares it with
    # the CVE-2026-18963 affected ranges. No authentication flow is attempted.
    class Scanner
      MITRE = ["T1592.002"].freeze
      AFFECTED_RANGES = [
        [[26, 0, 0], [26, 4, 15]],
        [[26, 5, 0], [26, 6, 6]],
        [[26, 7, 0], [26, 7, 2]]
      ].freeze
      VERSION_PATTERNS = [
        /<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*Keycloak[^"']*?(\d+\.\d+(?:\.\d+)?)/i,
        %r{\bKeycloak(?:\s+Server)?[\s/:-]+v?(\d+\.\d+(?:\.\d+)?)}i,
        /"keycloakVersion"\s*:\s*"(\d+\.\d+(?:\.\d+)?)"/i
      ].freeze

      def self.affected_version?(version)
        parsed = parse_version(version)
        return false unless parsed

        AFFECTED_RANGES.any? do |lower, upper|
          (parsed <=> lower) >= 0 && (parsed <=> upper).negative?
        end
      end

      def self.parse_version(version)
        parts = version.to_s.strip.split(".")
        return nil unless parts.size >= 2 && parts.all? { |part| part.match?(/\A\d+\z/) }

        [parts[0].to_i, parts[1].to_i, (parts[2] || 0).to_i]
      end

      def initialize(target, realm: "master", http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(target).sub(%r{/\z}, "")
        @realm = realm.to_s.strip.empty? ? "master" : realm.to_s.strip
        @http = http
        @timeout = timeout
      end

      def scan
        responses = {
          base: get("#{@base}/"),
          discovery: get(discovery_url),
          admin: get("#{@base}/admin/")
        }
        return base_result.merge(error: "Failed to reach target") if responses.values.all?(&:nil?)

        discovery = parse_json(responses[:discovery])
        issuer = discovery && discovery["issuer"]
        detected = keycloak?(responses, discovery)
        version, source = extract_version(responses, discovery)
        affected = detected && version && self.class.affected_version?(version)

        findings = []
        if detected
          findings << finding("keycloak_detected", "low", "Keycloak detected",
                              issuer: issuer, endpoint: discovery_url)
        end
        if version
          findings << finding("keycloak_version_disclosed", "low",
                              "Keycloak version #{version} is disclosed (#{source})",
                              version: version, source: source)
        end
        if affected
          findings << finding(
            "keycloak_affected_version", "high",
            "Keycloak #{version} is in the CVE-2026-18963 affected range; upgrade to " \
            "26.4.15, 26.6.6, 26.7.2 or 26.8.0+",
            version: version, cve: "CVE-2026-18963", source: source
          )
        end

        result = base_result.merge(
          keycloak: detected,
          version: version,
          version_source: source,
          affected: affected ? true : false,
          issuer: issuer,
          endpoints: endpoints_summary(responses),
          findings: findings,
          summary: {
            total: findings.size,
            by_severity: findings.each_with_object(Hash.new(0)) { |f, acc| acc[f[:severity]] += 1 }
          }
        )
        result[:note] = "Version not disclosed; verify the patch level manually" if detected && version.nil?
        result
      rescue StandardError => e
        base_result.merge(error: "Keycloak fingerprint failed: #{e.message}")
      end

      private

      def discovery_url
        realm = URI.encode_www_form_component(@realm)
        "#{@base}/realms/#{realm}/.well-known/openid-configuration"
      end

      def get(url)
        @http.request(url, open_timeout: @timeout, read_timeout: @timeout)
      end

      def parse_json(response)
        return nil unless response && response.code.to_i == 200

        parsed = JSON.parse(response.body.to_s)
        parsed.is_a?(Hash) ? parsed : nil
      rescue JSON::ParserError
        nil
      end

      def keycloak?(responses, discovery)
        return true if discovery_keycloak?(discovery)

        responses.reject { |key, _response| key == :discovery }.values.any? do |response|
          next false unless response

          body = response.body.to_s
          headers = response.each_header.to_h
          body.match?(/Keycloak|kcContext|kc-login/i) ||
            headers.values.compact.any? { |value| value.to_s.match?(/Keycloak/i) }
        end
      end

      def discovery_keycloak?(discovery)
        return false unless discovery.is_a?(Hash)

        issuer = discovery["issuer"].to_s
        auth = discovery["authorization_endpoint"].to_s
        token = discovery["token_endpoint"].to_s
        issuer.include?("/realms/") && auth.include?("/protocol/openid-connect/auth") ||
          token.include?("/protocol/openid-connect/token")
      end

      def extract_version(responses, discovery)
        responses.each do |name, response|
          next unless response

          headers = response.each_header.to_h
          header_version = headers["x-keycloak-version"] || headers["server"]
          match = header_version.to_s.match(%r{Keycloak[/ -]?(\d+\.\d+(?:\.\d+)?)}i)
          return [match[1], "#{name} header"] if match

          body = response.body.to_s
          VERSION_PATTERNS.each do |pattern|
            found = body[pattern, 1]
            return [found, "#{name} page"] if found
          end
        end

        if discovery.is_a?(Hash)
          discovery.each do |key, value|
            next unless key.to_s.match?(/version/i) && value.is_a?(String)

            return [value, "discovery document"]
          end
        end
        [nil, nil]
      end

      def endpoints_summary(responses)
        responses.each_with_object({}) do |(name, response), acc|
          acc[name] = response ? response.code.to_i : nil
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "keycloak_version",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end

      def base_result
        {
          url: @base,
          realm: @realm,
          keycloak: false,
          version: nil,
          version_source: nil,
          affected: false,
          issuer: nil,
          endpoints: {},
          findings: [],
          summary: { total: 0, by_severity: {} },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
