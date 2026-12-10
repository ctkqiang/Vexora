# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module CertTransparency
    # Queries crt.sh and summarises issuers, validity windows and SANs.
    class Scanner
      MITRE = ["T1596.003"].freeze
      ENDPOINT = "https://crt.sh/"

      def initialize(domain, http: Vexora::HTTP, limit: 200)
        @domain = domain.to_s.strip.downcase
        @http = http
        @limit = limit
      end

      def scan
        body = @http.fetch_text("#{ENDPOINT}?q=%25.#{@domain}&output=json")
        return { domain: @domain, error: "Failed to query certificate transparency logs" } unless body

        entries = parse(body)
        {
          domain: @domain,
          certificates: entries.size,
          issuers: issuers(entries),
          earliest: earliest(entries),
          latest: latest(entries),
          names: names(entries),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      private

      def parse(body)
        parsed = JSON.parse(body)
        parsed.is_a?(Array) ? parsed : []
      rescue JSON::ParserError
        []
      end

      def issuers(entries)
        entries.group_by { |entry| entry["issuer_name"] }.transform_values(&:size)
      end

      def earliest(entries)
        entries.map { |entry| entry["not_before"] }.compact.min
      end

      def latest(entries)
        entries.map { |entry| entry["not_after"] }.compact.max
      end

      def names(entries)
        entries.flat_map { |entry| entry["name_value"].to_s.split("\n") }
               .map(&:strip).map(&:downcase).reject(&:empty?).uniq.sort.first(@limit)
      end
    end
  end
end
