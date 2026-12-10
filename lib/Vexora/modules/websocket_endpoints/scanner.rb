# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module WebsocketEndpoints
    # Extracts WebSocket endpoints referenced by markup and JavaScript.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1596"].freeze

      CONSTRUCTOR = /new\s+WebSocket\s*\(\s*["']([^"']+)["']/.freeze
      LITERAL = %r{["'](wss?://[^"'\s]+)["']}.freeze

      def analyze(_response, resources)
        endpoints = resources.flat_map { |resource| endpoints_for(resource) }.uniq

        {
          url: @url,
          endpoints: endpoints.size,
          findings: endpoints.map { |endpoint| finding(endpoint) }
        }
      end

      private

      def endpoints_for(resource)
        content = resource[:content]
        content.scan(CONSTRUCTOR).flatten + content.scan(LITERAL).flatten
      end

      def finding(endpoint)
        {
          type: "websocket_endpoint",
          category: "websocket_endpoints",
          endpoint: endpoint,
          secure: endpoint.start_with?("wss://"),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
