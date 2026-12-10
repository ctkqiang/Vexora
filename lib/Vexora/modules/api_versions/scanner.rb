# frozen_string_literal: true

require "Vexora/probe"

module Vexora
  module ApiVersions
    # Probes common API version roots and reports the ones that respond.
    class Scanner
      MITRE = ["T1596"].freeze

      PATHS = %w[
        /api /api/v1 /api/v2 /api/v3 /api/v4
        /v1 /v2 /v3 /rest /rest/v1 /api/rest
      ].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        results = Vexora::Probe.paths(@base, PATHS, http: @http, timeout: @timeout)

        {
          url: @base,
          probed: PATHS.size,
          findings: results.map { |result| finding(result) }
        }
      end

      private

      def finding(result)
        {
          type: "api_version_root",
          category: "api_versions",
          path: result[:path],
          url: result[:url],
          status: result[:status],
          bytes: result[:body].bytesize,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
