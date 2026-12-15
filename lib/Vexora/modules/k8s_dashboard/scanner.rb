# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module K8sDashboard
    # Fingerprints the Kubernetes Dashboard from its SPA markup and probes the
    # dashboard's `/api/v1/*` backend routes with unauthenticated GET requests.
    class Scanner
      MITRE = %w[T1046 T1592.002].freeze
      MARKERS = [/Kubernetes Dashboard/i, /kubernetes-dashboard/i].freeze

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

        namespace_probe = probe("/api/v1/namespace")
        me_probe = probe("/api/v1/me")
        settings_probe = probe("/api/v1/settings/global")

        namespaces = extract_namespaces(namespace_probe[:json])
        namespace_exposed = namespace_probe[:status] == 200 && !namespace_probe[:json].nil? &&
                            namespace_probe[:json].is_a?(Hash) && namespace_probe[:json]["namespaces"].is_a?(Array)
        api_accessible = [me_probe, settings_probe].any? do |probe|
          probe[:status] == 200 && probe[:json].is_a?(Hash)
        end
        detected = markup_detected || namespace_exposed
        auth_required = [namespace_probe, me_probe, settings_probe].any? do |probe|
          [401, 403].include?(probe[:status])
        end

        findings = []
        if detected
          findings << finding("k8s_dashboard_detected", "low",
                              "Kubernetes Dashboard detected", final_url: final_url)
        end
        if namespace_exposed
          findings << finding("k8s_dashboard_unauthenticated", "high",
                              "Kubernetes Dashboard /api/v1/namespace answers without authentication " \
                              "(#{namespaces.size} namespaces visible)",
                              path: "/api/v1/namespace", status: namespace_probe[:status],
                              namespace_count: namespaces.size, namespaces: namespaces)
        elsif api_accessible
          endpoints = []
          endpoints << "/api/v1/me" if me_probe[:status] == 200 && me_probe[:json].is_a?(Hash)
          if settings_probe[:status] == 200 && settings_probe[:json].is_a?(Hash)
            endpoints << "/api/v1/settings/global"
          end
          findings << finding("k8s_dashboard_api_accessible", "medium",
                              "Kubernetes Dashboard API answers without authentication: #{endpoints.join(', ')}",
                              endpoints: endpoints)
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          url: @base,
          final_url: final_url || @base,
          status_code: status,
          detected: detected,
          authentication_required: auth_required,
          namespaces: namespaces,
          probes: {
            "namespace" => probe_summary(namespace_probe),
            "me" => probe_summary(me_probe),
            "settings" => probe_summary(settings_probe)
          },
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Kubernetes Dashboard probe failed: #{e.message}" }
      end

      private

      def probe(path)
        target = Vexora::HTTP.join(@base, path)
        response = target ? @http.request(target, open_timeout: @timeout, read_timeout: @timeout) : nil
        return { path: path, status: nil, json: nil } unless response

        parsed = parse_json(response.body.to_s)
        { path: path, status: response.code.to_i, json: parsed }
      end

      def parse_json(body)
        return nil if body.strip.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def probe_summary(probe)
        { path: probe[:path], status: probe[:status], json: !probe[:json].nil? }
      end

      def extract_namespaces(parsed)
        return [] unless parsed.is_a?(Hash) && parsed["namespaces"].is_a?(Array)

        parsed["namespaces"].map do |entry|
          if entry.is_a?(Hash)
            meta = entry["objectMeta"] || entry["metadata"] || entry
            meta["name"]
          else
            entry.to_s
          end
        end.compact.uniq
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "k8s_dashboard",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
