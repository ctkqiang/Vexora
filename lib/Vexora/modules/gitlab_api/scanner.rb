# frozen_string_literal: true

require "json"

require "Vexora/http"
require "Vexora/probe"

module Vexora
  module GitlabApi
    # Probes GitLab API v4 endpoints that can answer without authentication and
    # reports version disclosure, public projects and user enumeration.
    class Scanner
      MITRE = %w[T1596 T1213].freeze

      ENDPOINTS = {
        "/api/v4/version" => :version,
        "/api/v4/metadata" => :metadata,
        "/api/v4/projects" => :projects,
        "/api/v4/users" => :users,
        "/api/v4/groups" => :groups,
        "/api/v4/user" => :current_user
      }.freeze

      MAX_NAMES = 50

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        results = Vexora::Probe.paths(@base, ENDPOINTS.keys, http: @http, timeout: @timeout, statuses: [200])
        findings = results.map { |result| finding(result) }.compact

        {
          url: @base,
          probed: ENDPOINTS.size,
          unauthenticated: findings.any? { |entry| entry[:severity] == "high" },
          findings: findings
        }
      end

      private

      def finding(result)
        parsed = parse_json(result[:body])
        return nil if parsed.nil?

        case ENDPOINTS[result[:path]]
        when :version then version_finding(parsed)
        when :metadata then metadata_finding(parsed)
        when :current_user then user_finding(parsed)
        else collection_finding(ENDPOINTS[result[:path]], parsed)
        end
      end

      def version_finding(parsed)
        return nil unless parsed["version"]

        build("gitlab_version_disclosure", "info",
              "The GitLab version is exposed without authentication", version: parsed["version"])
      end

      def metadata_finding(parsed)
        build("gitlab_metadata_disclosure", "low",
              "GitLab instance metadata is exposed without authentication",
              version: parsed["version"], revision: parsed["revision"])
      end

      def user_finding(parsed)
        return nil unless parsed["id"]

        build("gitlab_user_disclosure", "high",
              "The API returns the current user without authentication",
              username: parsed["username"])
      end

      def collection_finding(key, parsed)
        return nil unless parsed.is_a?(Array)

        build("gitlab_api_unauthenticated", parsed.empty? ? "low" : "high",
              "The #{key} API endpoint answers without authentication",
              collection: key.to_s, count: parsed.size, names: names(parsed))
      end

      def names(entries)
        entries.map { |entry| entry_name(entry) }.compact.first(MAX_NAMES)
      end

      def entry_name(entry)
        return nil unless entry.is_a?(Hash)

        entry["path_with_namespace"] || entry["full_path"] || entry["username"] || entry["name"]
      end

      def parse_json(body)
        parsed = JSON.parse(body)
        parsed.is_a?(Hash) || parsed.is_a?(Array) ? parsed : nil
      rescue JSON::ParserError
        nil
      end

      def build(type, severity, description, extra = {})
        {
          type: type,
          category: "gitlab_api",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }.merge(extra)
      end
    end
  end
end
