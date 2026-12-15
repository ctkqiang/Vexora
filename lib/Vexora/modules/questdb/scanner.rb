# frozen_string_literal: true

require "json"
require "uri"

require "Vexora/http"

module Vexora
  module Questdb
    # Detects QuestDB's web console and HTTP API. Only when QuestDB is detected
    # does it issue a single read-only `SELECT 1` to `/exec`; no writes or
    # configuration changes are performed.
    class Scanner
      MITRE = %w[T1046 T1592.002 T1213].freeze
      CONSOLE_MARKERS = [/QuestDB/i].freeze
      SELECT_CANARY_PATH = "/exec?query=SELECT%201"

      def initialize(target, port: 9000, http: Vexora::HTTP, timeout: 10)
        @raw = target.to_s.strip
        @port = (port || 9000).to_i
        @http = http
        @timeout = timeout
        @base = base_url
      end

      def scan
        response, final_url = @http.fetch(@base, max_redirects: 3)
        body = response ? response.body.to_s.dup.force_encoding("UTF-8") : ""
        console_detected = response && response.code.to_i == 200 &&
                           CONSOLE_MARKERS.any? { |marker| body.match?(marker) }

        status_response = get("/status")
        status_json = status_response && status_response.code.to_i == 200 ? parse_json(status_response.body.to_s) : nil
        status_json = nil unless status_json.is_a?(Hash)
        status_mentions_questdb = status_response && status_response.body.to_s.match?(/QuestDB/i)
        detected = console_detected || (status_json.is_a?(Hash) && status_mentions_questdb)

        version = extract_version(status_json)
        query_ok = false
        api_auth_required = false

        if detected
          exec_response = get(SELECT_CANARY_PATH)
          if exec_response && exec_response.code.to_i == 200
            parsed = parse_json(exec_response.body.to_s)
            query_ok = parsed.is_a?(Hash) && parsed["dataset"].is_a?(Array) && parsed["columns"].is_a?(Array)
          elsif exec_response && [401, 403].include?(exec_response.code.to_i)
            api_auth_required = true
          end
        end

        findings = []
        if detected
          findings << finding("questdb_detected", "low", "QuestDB HTTP interface detected", final_url: final_url)
        end
        if version
          findings << finding("questdb_version_disclosed", "low",
                              "QuestDB version #{version} is disclosed", version: version)
        end
        if console_detected
          findings << finding("questdb_console_exposed", "medium",
                              "QuestDB Web Console is reachable at #{@base}")
        end
        if query_ok
          findings << finding("questdb_http_api_unauthenticated", "high",
                              "QuestDB /exec executed a read-only SELECT 1 without authentication")
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          target: @raw,
          url: @base,
          detected: detected,
          console: console_detected,
          version: version,
          query_ok: query_ok,
          api_auth_required: api_auth_required,
          status: status_json,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { target: @raw, url: @base, error: "QuestDB probe failed: #{e.message}" }
      end

      private

      def base_url
        raw = @raw
        raw = "http://#{raw}" unless raw.match?(%r{\Ahttps?://}i)
        uri = URI.parse(raw)
        match = @raw.match(%r{\Ahttps?://(?:[^/@]+@)?(?:\[[^\]]+\]|[^/:?#]+):(\d+)}i)
        port = match ? match[1].to_i : @port
        "#{uri.scheme}://#{uri.host}:#{port}"
      rescue URI::Error
        @raw
      end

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
        return nil unless status_json.is_a?(Hash)

        version = status_json["version"] || status_json["Version"]
        version.to_s.strip.empty? ? nil : version.to_s
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "questdb",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
