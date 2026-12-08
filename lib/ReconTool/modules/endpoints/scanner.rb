# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module Endpoints
    # Extracts candidate API endpoints and internal paths from page markup and
    # JavaScript.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1596"].freeze

      API_HINT = %r{/(?:api|v\d+|graphql|rest|internal|admin|oauth|auth|user|account)s?(?:/|\?|$)}i.freeze

      ABSOLUTE_URL = %r{["'](https?://[^"'\s<>\\]+)["']}.freeze
      QUOTED_PATH = %r{["'](/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{3,})["']}.freeze
      FETCH_CALL = /\b(?:fetch|axios(?:\.\w+)?|open)\s*\(\s*["']([^"'\s<>]+)["']/.freeze.freeze

      NOISE = /\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|css|map)(?:\?|$)/i.freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| harvest(resource) }

        {
          url: @url,
          endpoints: findings.size,
          findings: dedupe(findings)
        }
      end

      private

      def harvest(resource)
        content = resource[:content]

        candidates = []
        candidates.concat(content.scan(ABSOLUTE_URL).flatten.map { |value| [value, "absolute"] })
        candidates.concat(content.scan(FETCH_CALL).flatten.map { |value| [value, "fetch_call"] })
        candidates.concat(content.scan(QUOTED_PATH).flatten.map { |value| [value, "path"] })

        candidates.map { |value, kind| build(value, kind, resource) }.compact
      end

      def build(value, kind, resource)
        return nil if value.empty? || value.match?(NOISE)
        return nil unless interesting?(value, kind)

        {
          type: "endpoint",
          category: "endpoints",
          value: value,
          kind: kind,
          scope: scope_of(value, resource),
          source: resource[:url],
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      def scope_of(value, resource)
        joined = ReconTool::HTTP.join(resource[:url], value)
        ReconTool::HTTP.same_origin?(joined, resource[:url]) ? "same-origin" : "external"
      end

      def interesting?(value, kind)
        return true if kind == "fetch_call"
        return true if value.match?(API_HINT)

        false
      end

      def dedupe(findings)
        findings.uniq { |finding| finding[:value] }
      end
    end
  end
end
