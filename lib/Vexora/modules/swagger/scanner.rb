# frozen_string_literal: true

require "json"
require "yaml"

require "Vexora/probe"

module Vexora
  module Swagger
    # Locates Swagger/OpenAPI specifications and summarises what they expose.
    class Scanner
      MITRE = %w[T1596 T1213].freeze

      PATHS = %w[
        /swagger.json /swagger/v1/swagger.json /swagger/v2/swagger.json
        /openapi.json /openapi.yaml /openapi.yml
        /api-docs /api-docs.json /v2/api-docs /v3/api-docs
        /api/swagger.json /api/openapi.json /docs/swagger.json
        /swagger-ui.html /swagger-ui/
      ].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        results = Vexora::Probe.paths(@base, PATHS, http: @http, timeout: @timeout)
        findings = results.map { |result| finding(result) }

        {
          url: @base,
          probed: PATHS.size,
          specs: findings.count { |entry| entry[:spec] },
          findings: findings
        }
      end

      private

      def finding(result)
        spec = parse(result[:body])

        {
          type: "swagger_spec",
          category: "swagger",
          severity: spec ? "medium" : "low",
          path: result[:path],
          url: result[:url],
          status: result[:status],
          spec: !spec.nil?,
          title: dig_info(spec, "title"),
          version: dig_info(spec, "version"),
          openapi: spec && (spec["openapi"] || spec["swagger"]),
          servers: spec && (spec["servers"] || spec["host"]),
          endpoints: spec && spec["paths"].is_a?(Hash) ? spec["paths"].keys : [],
          security_schemes: security_schemes(spec),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def parse(body)
        parsed = JSON.parse(body)
        parsed.is_a?(Hash) ? parsed : nil
      rescue JSON::ParserError
        parse_yaml(body)
      end

      def parse_yaml(body)
        parsed = YAML.safe_load(body)
        parsed.is_a?(Hash) ? parsed : nil
      rescue Psych::SyntaxError
        nil
      end

      def dig_info(spec, key)
        spec && spec["info"].is_a?(Hash) ? spec["info"][key] : nil
      end

      def security_schemes(spec)
        return [] unless spec.is_a?(Hash)

        schemes = (spec["components"] || {})["securitySchemes"] || spec["securityDefinitions"] || {}
        schemes.is_a?(Hash) ? schemes.keys : []
      end
    end
  end
end
