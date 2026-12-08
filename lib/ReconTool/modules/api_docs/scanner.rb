# frozen_string_literal: true

require "json"

require "ReconTool/http"

module ReconTool
  module ApiDocs
    # Probes for exposed API documentation and, for GraphQL, attempts an
    # introspection query.
    class Scanner
      MITRE = %w[T1596 T1213].freeze

      PATHS = {
        "/swagger" => "swagger_ui",
        "/swagger-ui.html" => "swagger_ui",
        "/swagger-ui/" => "swagger_ui",
        "/swagger.json" => "swagger_spec",
        "/swagger/v1/swagger.json" => "swagger_spec",
        "/openapi.json" => "openapi_spec",
        "/api-docs" => "api_docs",
        "/v2/api-docs" => "api_docs",
        "/v3/api-docs" => "api_docs",
        "/.well-known/openapi.json" => "openapi_spec",
        "/graphql" => "graphql",
        "/api/graphql" => "graphql",
        "/graphiql" => "graphql_ui"
      }.freeze

      GRAPHQL_PATHS = ["/graphql", "/api/graphql"].freeze
      INTROSPECTION = '{"query":"{ __schema { queryType { name } } }"}'

      def initialize(url, timeout: 10)
        @url = ReconTool::HTTP.normalize(url)
        @timeout = timeout
      end

      def scan
        base = ReconTool::HTTP.request(@url, open_timeout: @timeout, read_timeout: @timeout)
        return { url: @url, error: "Failed to retrieve page" } unless base

        findings = PATHS.map { |path, kind| probe(path, kind) }.compact

        {
          url: @url,
          probed: PATHS.size,
          findings: findings
        }
      end

      private

      def probe(path, kind)
        target = ReconTool::HTTP.join(@url, path)
        return nil unless target

        response = ReconTool::HTTP.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response && response.code.to_i == 200

        finding(path, kind, response, target)
      end

      def finding(path, kind, response, target)
        result = {
          type: kind,
          category: "api_docs",
          severity: "medium",
          path: path,
          url: target,
          bytes: response.body.to_s.bytesize,
          description: "API documentation is publicly reachable",
          mitre: ReconTool::Mitre.techniques(MITRE)
        }

        result[:introspection] = graphql_introspection(target) if GRAPHQL_PATHS.include?(path)
        result
      end

      def graphql_introspection(target)
        response = ReconTool::HTTP.request(
          target,
          method: :post,
          headers: { "Content-Type" => "application/json" },
          body: INTROSPECTION,
          open_timeout: @timeout,
          read_timeout: @timeout
        )
        return false unless response && response.code.to_i == 200

        JSON.parse(response.body.to_s).key?("data")
      rescue JSON::ParserError
        false
      end
    end
  end
end
