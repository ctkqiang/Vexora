# frozen_string_literal: true

require "Vexora/modules/graphql_schema/scanner"

module Vexora
  module Modules
    # GraphQL schema introspection module.
    class GraphqlSchema < Vexora::Module
      describe "graphql_schema",
               "Detect GraphQL endpoints and dump the schema when introspection is enabled.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::GraphqlSchema::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
