# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Grafana
    # Fingerprints a Grafana instance and checks whether its API exposes
    # health/version, search results, datasources or users without auth.
    class Scanner
      MITRE = %w[T1046 T1592.002 T1213].freeze
      MARKERS = [/Grafana/i].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        response, final_url = @http.fetch(@base, max_redirects: 3)
        status = response ? response.code.to_i : nil
        body = response ? response.body.to_s.dup.force_encoding("UTF-8") : ""
        markup_detected = MARKERS.any? { |marker| body.match?(marker) }

        health_response = get("/api/health")
        health = health_response && health_response.code.to_i == 200 ? parse_json(health_response.body.to_s) : nil
        valid_health = health.is_a?(Hash) &&
                       (health.key?("version") || health.key?("database") || health.key?("commit"))
        health = nil unless valid_health
        detected = markup_detected || !health.nil?

        version = health && health["version"]
        database = health && health["database"]
        commit = health && health["commit"]

        search_response = get("/api/search?query=")
        dashboards = []
        anonymous_access = false
        if search_response && search_response.code.to_i == 200
          parsed = parse_json(search_response.body.to_s)
          if parsed.is_a?(Array)
            anonymous_access = true
            dashboards = parsed.first(50).map do |entry|
              next nil unless entry.is_a?(Hash)

              { uid: entry["uid"], title: entry["title"], url: entry["url"], type: entry["type"] }
            end.compact
          end
        end

        datasource_response = get("/api/datasources")
        datasources = []
        if datasource_response && datasource_response.code.to_i == 200
          parsed = parse_json(datasource_response.body.to_s)
          if parsed.is_a?(Array)
            datasources = parsed.first(50).map do |entry|
              next nil unless entry.is_a?(Hash)

              { name: entry["name"], type: entry["type"], url: entry["url"] }
            end.compact
          end
        end

        users_response = get("/api/users")
        users_exposed = users_response && users_response.code.to_i == 200 &&
                        parse_json(users_response.body.to_s).is_a?(Array)

        findings = []
        if detected
          findings << finding("grafana_detected", "low", "Grafana detected", final_url: final_url)
        end
        if version
          findings << finding("grafana_version_disclosed", "low",
                              "Grafana version #{version} is disclosed via /api/health", version: version)
        end
        if anonymous_access
          findings << finding("grafana_anonymous_access", "high",
                              "Grafana /api/search answers anonymously (#{dashboards.size} dashboards visible)",
                              dashboard_count: dashboards.size)
        end
        unless datasources.empty?
          findings << finding("grafana_datasources_exposed", "high",
                              "Grafana /api/datasources exposes #{datasources.size} datasource configuration(s)",
                              datasource_count: datasources.size)
        end
        if users_exposed
          findings << finding("grafana_users_exposed", "high",
                              "Grafana /api/users answers without authentication")
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          url: @base,
          final_url: final_url || @base,
          status_code: status,
          grafana: detected,
          version: version,
          database: database,
          commit: commit,
          anonymous_access: anonymous_access,
          dashboard_count: dashboards.size,
          dashboards: dashboards,
          datasource_count: datasources.size,
          datasources: datasources,
          users_exposed: users_exposed,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Grafana probe failed: #{e.message}" }
      end

      private

      def get(path)
        target = Vexora::HTTP.join(@base, path)
        return nil unless target

        @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
      end

      def parse_json(body)
        return nil if body.strip.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "grafana",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
