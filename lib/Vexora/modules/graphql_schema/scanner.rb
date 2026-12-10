# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module GraphqlSchema
    # Detects GraphQL endpoints and attempts an introspection query.
    class Scanner
      MITRE = %w[T1596 T1213].freeze

      PATHS = %w[/graphql /api/graphql /v1/graphql /gql /query].freeze
      MAX_TYPES = 200
      INTROSPECTION = JSON.generate(
        query: "{ __schema { queryType { name } mutationType { name } subscriptionType { name } " \
               "types { name kind } } }"
      )

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        findings = PATHS.map { |path| probe(path) }.compact

        {
          url: @base,
          probed: PATHS.size,
          findings: findings
        }
      end

      private

      def probe(path)
        url = Vexora::HTTP.join(@base, path)
        return nil unless url

        response = @http.request(
          url,
          method: :post,
          headers: { "Content-Type" => "application/json" },
          body: INTROSPECTION,
          open_timeout: @timeout,
          read_timeout: @timeout
        )
        return nil unless response && response.code.to_i == 200

        schema = introspection(response.body.to_s)
        finding(path, url, schema)
      end

      def introspection(body)
        parsed = JSON.parse(body)
        parsed["data"] && parsed["data"]["__schema"]
      rescue JSON::ParserError
        nil
      end

      def finding(path, url, schema)
        types = schema && Array(schema["types"]).map { |type| type["name"] }.compact

        {
          type: "graphql_endpoint",
          category: "graphql_schema",
          severity: schema ? "medium" : "low",
          path: path,
          url: url,
          introspection: !schema.nil?,
          query_type: schema && (schema["queryType"] || {})["name"],
          mutation_type: schema && (schema["mutationType"] || {})["name"],
          type_count: types ? types.size : 0,
          types: types ? types.first(MAX_TYPES) : [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
