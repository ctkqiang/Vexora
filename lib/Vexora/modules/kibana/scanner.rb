# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Kibana
    # Fingerprints Kibana from markup and `kbn-*` response headers, then probes
    # `/api/status`, `/api/spaces/space` and saved objects for exposure.
    class Scanner
      MITRE = %w[T1046 T1592.002 T1213].freeze
      MARKER = /Kibana/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        response, final_url = @http.fetch(@base, max_redirects: 3)
        status = response ? response.code.to_i : nil
        headers = response ? response.each_header.to_h : {}
        body = response ? response.body.to_s.dup.force_encoding("UTF-8") : ""
        header_version = headers["kbn-version"]
        header_name = headers["kbn-name"]
        markup_detected = body.match?(MARKER) || !header_name.nil? || !header_version.nil?

        status_response = get("/api/status")
        status_json = status_response && status_response.code.to_i == 200 ? parse_json(status_response.body.to_s) : nil
        status_json = nil unless status_json.is_a?(Hash) && status_json.key?("version")
        detected = markup_detected || !status_json.nil?
        version = extract_version(status_json) || header_version
        status_level = dig(status_json, "status", "overall", "level")

        spaces_response = get("/api/spaces/space")
        spaces_exposed = false
        spaces_count = 0
        if spaces_response && spaces_response.code.to_i == 200
          parsed = parse_json(spaces_response.body.to_s)
          if parsed.is_a?(Array)
            spaces_exposed = true
            spaces_count = parsed.size
          end
        end

        saved_response = get("/api/saved_objects/_find?type=dashboard")
        saved_exposed = false
        saved_count = 0
        if saved_response && saved_response.code.to_i == 200
          parsed = parse_json(saved_response.body.to_s)
          if parsed.is_a?(Hash) && parsed["saved_objects"].is_a?(Array)
            saved_exposed = true
            saved_count = parsed["saved_objects"].size
            saved_count = parsed["total"] if parsed["total"].is_a?(Integer) && parsed["total"] > saved_count
          end
        end

        auth_required = [spaces_response, saved_response].any? do |probe|
          probe && [401, 403].include?(probe.code.to_i)
        end

        findings = []
        if detected
          findings << finding("kibana_detected", "low", "Kibana detected", final_url: final_url)
        end
        if version
          findings << finding("kibana_version_disclosed", "low",
                              "Kibana version #{version} is disclosed", version: version)
        end
        if spaces_exposed
          findings << finding("kibana_spaces_exposed", "medium",
                              "Kibana /api/spaces/space answers without authentication (#{spaces_count} spaces)",
                              spaces_count: spaces_count)
        end
        if saved_exposed
          findings << finding("kibana_saved_objects_exposed", "high",
                              "Kibana saved objects API answers without authentication " \
                              "(#{saved_count} dashboards)",
                              saved_objects_count: saved_count)
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          url: @base,
          final_url: final_url || @base,
          status_code: status,
          kibana: detected,
          version: version,
          status_level: status_level,
          authentication_required: auth_required,
          spaces_exposed: spaces_exposed,
          spaces_count: spaces_count,
          saved_objects_exposed: saved_exposed,
          saved_objects_count: saved_count,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Kibana probe failed: #{e.message}" }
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

      def extract_version(status_json)
        return nil unless status_json

        version = status_json["version"]
        return version["number"] if version.is_a?(Hash)
        return version if version.is_a?(String) && !version.empty?

        nil
      end

      def dig(hash, *keys)
        keys.reduce(hash) do |current, key|
          return nil unless current.is_a?(Hash)

          current[key]
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "kibana",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
