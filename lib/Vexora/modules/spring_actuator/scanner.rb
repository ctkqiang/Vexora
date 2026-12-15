# frozen_string_literal: true

require "json"

require "Vexora/http"
require "Vexora/soft404"

module Vexora
  module SpringActuator
    # Probes Spring Boot Actuator surfaces using the `/actuator` links index
    # when available, falling back to the legacy Spring Boot 1.x root paths.
    # Only safe GET probes are issued; mutating endpoints (shutdown, restart,
    # refresh, pause, resume) are never requested.
    class Scanner
      MITRE = %w[T1592.002 T1213 T1552.001].freeze

      ENDPOINTS = {
        "env" => {
          path: "/actuator/env", legacy: "/env", type: "spring_actuator_env_exposed",
          severity: "high", label: "environment properties"
        },
        "heapdump" => {
          path: "/actuator/heapdump", legacy: "/heapdump", type: "spring_actuator_heapdump_exposed",
          severity: "high", label: "JVM heap dump"
        },
        "jolokia" => {
          path: "/actuator/jolokia", legacy: "/jolokia", type: "spring_actuator_jolokia_exposed",
          severity: "high", label: "Jolokia MBean bridge"
        },
        "gateway" => {
          path: "/actuator/gateway/routes", legacy: nil, type: "spring_actuator_gateway_routes_exposed",
          severity: "high", label: "Spring Cloud Gateway routes"
        },
        "configprops" => {
          path: "/actuator/configprops", legacy: "/configprops", type: "spring_actuator_configprops_exposed",
          severity: "high", label: "configuration properties"
        },
        "mappings" => {
          path: "/actuator/mappings", legacy: "/mappings", type: "spring_actuator_mappings_exposed",
          severity: "medium", label: "request mappings"
        },
        "beans" => {
          path: "/actuator/beans", legacy: "/beans", type: "spring_actuator_beans_exposed",
          severity: "medium", label: "bean inventory"
        },
        "loggers" => {
          path: "/actuator/loggers", legacy: "/loggers", type: "spring_actuator_loggers_exposed",
          severity: "medium", label: "logger configuration"
        },
        "threaddump" => {
          path: "/actuator/threaddump", legacy: "/dump", type: "spring_actuator_threaddump_exposed",
          severity: "medium", label: "thread dump"
        },
        "httptrace" => {
          path: "/actuator/httptrace", legacy: "/trace", type: "spring_actuator_httptrace_exposed",
          severity: "medium", label: "HTTP trace data"
        },
        "logfile" => {
          path: "/actuator/logfile", legacy: "/logfile", type: "spring_actuator_logfile_exposed",
          severity: "medium", label: "log file"
        },
        "metrics" => {
          path: "/actuator/metrics", legacy: "/metrics", type: "spring_actuator_metrics_exposed",
          severity: "low", label: "metrics"
        },
        "scheduledtasks" => {
          path: "/actuator/scheduledtasks", legacy: nil, type: "spring_actuator_scheduledtasks_exposed",
          severity: "low", label: "scheduled tasks"
        },
        "caches" => {
          path: "/actuator/caches", legacy: nil, type: "spring_actuator_caches_exposed",
          severity: "low", label: "caches"
        }
      }.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        baseline = Vexora::Soft404.baseline(@http, @base, @timeout)
        root_response = request("/actuator")
        links = parse_links(root_response)
        root_detected = !links.empty?

        health = probe_health(baseline)
        targets = links.any? ? discovered_targets(links) : fallback_targets
        findings = []
        exposed = []
        protected_paths = []

        targets.each do |key, path|
          response = request(path)
          next unless response

          status = response.code.to_i
          if status == 200 && valid_response?(key, response) && !Vexora::Soft404.soft?(response, baseline, path)
            definition = ENDPOINTS.fetch(key)
            exposed << { endpoint: key, path: path, severity: definition[:severity],
                         bytes: response.body.to_s.bytesize }
            findings << finding(definition[:type], definition[:severity],
                                "#{definition[:label].capitalize} exposed at #{path}",
                                endpoint: key, path: path, status: status,
                                bytes: response.body.to_s.bytesize)
          elsif [401, 403].include?(status)
            protected_paths << path
          end
        end

        detected = root_detected || !exposed.empty? || !health.nil?
        if detected
          findings.unshift(finding("spring_actuator_detected", "low",
                                   "Spring Boot Actuator surface detected",
                                   endpoints: exposed.map { |entry| entry[:endpoint] }))
        end

        by_severity = Hash.new(0)
        findings.each { |entry| by_severity[entry[:severity]] += 1 }

        {
          url: @base,
          actuator: detected,
          root_links: links,
          health: health,
          endpoints: exposed,
          protected: protected_paths.uniq,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Spring Actuator probe failed: #{e.message}" }
      end

      private

      def request(path)
        target = Vexora::HTTP.join(@base, path)
        return nil unless target

        @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
      end

      def parse_links(response)
        return [] unless response && response.code.to_i == 200

        parsed = JSON.parse(response.body.to_s)
        return [] unless parsed.is_a?(Hash) && parsed["_links"].is_a?(Hash)

        parsed["_links"].keys
      rescue JSON::ParserError
        []
      end

      def probe_health(baseline)
        %w[/actuator/health /health].each do |path|
          response = request(path)
          next unless response && response.code.to_i == 200

          body = response.body.to_s
          next unless body.include?("\"status\"") && body.match?(/UP|DOWN|OUT_OF_SERVICE|UNKNOWN/)
          next if Vexora::Soft404.soft?(response, baseline, path)

          return { path: path, status: response.code.to_i, bytes: body.bytesize }
        end
        nil
      end

      def discovered_targets(links)
        links.each_with_object([]) do |key, targets|
          definition = ENDPOINTS[key]
          next unless definition

          targets << [key, definition[:path]]
        end
      end

      def fallback_targets
        ENDPOINTS.flat_map do |key, definition|
          paths = [definition[:path], definition[:legacy]].compact
          paths.map { |path| [key, path] }
        end
      end

      def valid_response?(key, response)
        body = response.body.to_s
        return false if body.strip.empty?

        content_type = response["content-type"].to_s
        case key
        when "heapdump"
          body.start_with?("JAVA PROFILE") || content_type.include?("octet-stream") || body.bytesize > 1024
        when "env"
          body.include?("propertySources") || body.include?("activeProfiles") || body.include?("systemProperties")
        when "jolokia"
          body.include?("agent") || body.include?("value") || body.include?("status")
        when "gateway"
          body.include?("routes") || body.include?("predicates") || body.lstrip.start_with?("[")
        when "configprops", "beans"
          body.include?("beans") || body.include?("contexts")
        when "mappings"
          body.include?("mappings") || body.include?("contexts") || body.include?("servlet")
        when "loggers"
          body.include?("loggers") || body.include?("levels")
        when "threaddump"
          body.include?("threads") || body.include?("threadName") || body.include?("Full thread dump")
        when "httptrace"
          body.include?("traces") || body.include?("exchanges")
        when "metrics"
          body.include?("\"names\"") || body.include?("measurements")
        when "scheduledtasks"
          body.include?("cron") || body.include?("fixedDelay") || body.include?("fixedRate") ||
            body.include?("scheduled")
        when "caches"
          body.include?("cacheManagers") || body.include?("caches")
        when "logfile"
          !body.match?(/\A\s*<html/i)
        else
          !body.match?(/\A\s*<html/i)
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "spring_actuator",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
