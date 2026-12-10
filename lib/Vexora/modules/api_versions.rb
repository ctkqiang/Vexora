# frozen_string_literal: true

require "Vexora/modules/api_versions/scanner"

module Vexora
  module Modules
    # API version root discovery module.
    class ApiVersions < Vexora::Module
      describe "api_versions",
               "Probe common API version roots (/api/v1, /v2, /rest) for reachable APIs.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::ApiVersions::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
