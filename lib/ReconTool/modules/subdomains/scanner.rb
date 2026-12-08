# frozen_string_literal: true

require "json"

require "ReconTool/http"

module ReconTool
  module Subdomains
    # Enumerates subdomains using certificate transparency logs from crt.sh.
    class Scanner
      MITRE = ["T1596.001"].freeze
      ENDPOINT = "https://crt.sh/"

      def initialize(domain, http: ReconTool::HTTP, limit: 200)
        @domain = domain.to_s.strip.downcase
        @http = http
        @limit = limit
      end

      def scan
        body = @http.fetch_text("#{ENDPOINT}?q=%25.#{@domain}&output=json")
        return { domain: @domain, error: "Failed to query certificate transparency logs" } unless body

        names = parse(body)
        {
          domain: @domain,
          count: names.size,
          subdomains: names.first(@limit),
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      private

      def parse(body)
        JSON.parse(body).flat_map { |entry| entry["name_value"].to_s.split("\n") }
            .map(&:strip).map(&:downcase).reject(&:empty?).uniq.sort
      rescue JSON::ParserError
        []
      end
    end
  end
end
