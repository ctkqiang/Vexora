# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module MethodOverride
    # Compares a plain POST with the same POST plus X-HTTP-Method-Override and
    # flags overrides that change the response.
    class Scanner
      MITRE = ["T1595.002"].freeze
      OVERRIDES = %w[DELETE PUT PATCH].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        baseline = post
        return { url: @url, error: "Failed to retrieve page" } unless baseline

        findings = OVERRIDES.map { |method| probe(method, baseline) }.compact

        {
          url: @url,
          baseline_status: baseline.code.to_i,
          findings: findings
        }
      end

      private

      def post(extra_headers = {})
        @http.request(
          @url,
          method: :post,
          headers: { "Content-Type" => "application/x-www-form-urlencoded" }.merge(extra_headers),
          open_timeout: @timeout,
          read_timeout: @timeout
        )
      end

      def probe(method, baseline)
        response = post("X-HTTP-Method-Override" => method)
        return nil unless response
        return nil if response.code.to_i == baseline.code.to_i

        {
          type: "method_override",
          category: "method_override",
          severity: "medium",
          override: method,
          baseline_status: baseline.code.to_i,
          override_status: response.code.to_i,
          description: "X-HTTP-Method-Override: #{method} changed the response status",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
