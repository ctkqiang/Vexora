# frozen_string_literal: true

require "Vexora/modules/api_docs/scanner"

module Vexora
  module Modules
    # API documentation discovery module.
    class ApiDocs < Vexora::Module
      describe "api_docs",
               "Discover exposed API documentation (Swagger/OpenAPI) and GraphQL endpoints.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::ApiDocs::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
