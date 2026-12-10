# frozen_string_literal: true

require "Vexora/modules/swagger/scanner"

module Vexora
  module Modules
    # Swagger / OpenAPI specification discovery module.
    class Swagger < Vexora::Module
      describe "swagger",
               "Locate and parse exposed Swagger/OpenAPI specifications (endpoints, servers, auth).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::Swagger::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
