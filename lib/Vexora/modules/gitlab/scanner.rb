# frozen_string_literal: true

require "json"

require "Vexora/http"
require "Vexora/probe"

module Vexora
  module Gitlab
    # Fingerprints a self-hosted GitLab instance and enumerates its
    # unauthenticated surface (version, open sign-up, health endpoints).
    class Scanner
      MITRE = %w[T1592.002 T1596].freeze

      HEADER_SIGNATURES = {
        "x-gitlab-meta" => "GitLab meta header",
        "x-gitlab-feature-flags" => "GitLab feature flags header",
        "x-gitlab-lb" => "GitLab load balancer header"
      }.freeze

      BODY_SIGNATURES = [
        /gon\.gitlab_url/,
        /GitLab (?:Community|Enterprise) Edition/i,
        %r{assets/gitlab-},
        /data-gitlab-/
      ].freeze

      PATHS = %w[
        /users/sign_in /users/sign_up /explore /help
        /api/v4/version /-/health /-/readiness
      ].freeze

      VERSION = /GitLab (?:Community|Enterprise) Edition\s+([\d.]+)/i.freeze
      HEALTH_BODY = "GitLab OK"

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        response = @http.request(@base, open_timeout: @timeout, read_timeout: @timeout)
        return { url: @base, error: "Failed to retrieve page" } unless response

        headers = response.each_header.to_h
        body = response.body.to_s
        probes = Vexora::Probe.paths(@base, PATHS, http: @http, timeout: @timeout)
        version = version_from(body, probes)
        detected = detected?(headers, body, probes)

        {
          url: @base,
          gitlab: detected,
          version: version,
          sign_up_open: probes.any? { |probe| probe[:path] == "/users/sign_up" },
          health_exposed: health?(probes),
          findings: findings(detected, version, probes),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      private

      def detected?(headers, body, probes)
        HEADER_SIGNATURES.keys.any? { |name| headers.key?(name) } ||
          BODY_SIGNATURES.any? { |pattern| body.match?(pattern) } ||
          probes.any? { |probe| probe[:path] == "/users/sign_in" } ||
          health?(probes)
      end

      def health?(probes)
        probes.any? do |probe|
          probe[:path] == "/-/health" && probe[:body].to_s.include?(HEALTH_BODY)
        end
      end

      def version_from(body, probes)
        body_version = body[VERSION, 1]
        return body_version if body_version

        probe_version(probes, "/api/v4/version", "version") ||
          probe_version(probes, "/help", nil)
      end

      def probe_version(probes, path, key)
        probe = probes.find { |entry| entry[:path] == path }
        return nil unless probe

        if key
          parsed = parse_json(probe[:body])
          parsed && parsed[key]
        else
          probe[:body].to_s[VERSION, 1]
        end
      end

      def parse_json(body)
        parsed = JSON.parse(body)
        parsed.is_a?(Hash) ? parsed : nil
      rescue JSON::ParserError
        nil
      end

      def findings(detected, version, probes)
        return [] unless detected

        results = [finding("gitlab_detected", "info", "A GitLab instance is running at this host")]
        if version
          results << finding("gitlab_version", "info", "GitLab version disclosed: #{version}", version: version)
        end
        if probes.any? { |probe| probe[:path] == "/users/sign_up" }
          results << finding("gitlab_open_registration", "medium",
                             "Self-service sign-up is enabled, so anyone can create an account")
        end
        if health?(probes)
          results << finding("gitlab_health_exposed", "low", "The GitLab health endpoint is publicly reachable")
        end
        results
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "gitlab",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }.merge(extra)
      end
    end
  end
end
