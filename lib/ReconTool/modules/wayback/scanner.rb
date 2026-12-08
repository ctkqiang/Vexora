# frozen_string_literal: true

require "json"

require "ReconTool/http"

module ReconTool
  module Wayback
    # Harvests historical URLs from the Wayback Machine CDX API.
    class Scanner
      MITRE = ["T1596.003"].freeze
      ENDPOINT = "http://web.archive.org/cdx/search/cdx"

      def initialize(domain, http: ReconTool::HTTP, limit: 200)
        @domain = domain.to_s.strip
        @http = http
        @limit = limit
      end

      def scan
        body = @http.fetch_text(query)
        return { domain: @domain, error: "Failed to query the Wayback Machine" } unless body

        urls = parse(body)
        {
          domain: @domain,
          count: urls.size,
          urls: urls,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      private

      def query
        "#{ENDPOINT}?url=#{@domain}&matchType=domain&collapse=urlkey&limit=#{@limit}&output=json"
      end

      def parse(body)
        rows = JSON.parse(body)
        return [] unless rows.is_a?(Array) && !rows.empty?

        header = rows.first
        index = header.index("original") || 2
        rows.drop(1).map { |row| row[index] }.compact.uniq
      rescue JSON::ParserError
        []
      end
    end
  end
end
