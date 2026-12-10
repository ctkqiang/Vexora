# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module SpaRoutes
    # Extracts client-side route paths and highlights the interesting ones.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1596"].freeze

      ROUTE_PATTERNS = [
        %r{path\s*:\s*["'](/[^"']*)["']},
        %r{path\s*=\s*["'](/[^"']*)["']},
        %r{\bto\s*=\s*["'](/[^"']*)["']}
      ].freeze

      INTERESTING = %r{/admin|/dashboard|/internal|/debug|/settings|/account|/manage|/console}i.freeze

      def analyze(_response, resources)
        routes = resources.flat_map { |resource| routes_for(resource) }.uniq

        {
          url: @url,
          routes: routes.size,
          findings: routes.map { |route| finding(route) }
        }
      end

      private

      def routes_for(resource)
        ROUTE_PATTERNS.flat_map { |pattern| resource[:content].scan(pattern).flatten }
                      .map(&:strip).reject(&:empty?).uniq
      end

      def finding(route)
        {
          type: "spa_route",
          category: "spa_routes",
          route: route,
          interesting: route.match?(INTERESTING),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
