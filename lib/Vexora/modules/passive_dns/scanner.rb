# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module PassiveDns
    # Looks up hostnames for a domain through a passive DNS source (HackerTarget
    # by default).
    class Scanner
      MITRE = ["T1596.001"].freeze
      ENDPOINT = "https://api.hackertarget.com/hostsearch/"

      def initialize(domain, http: Vexora::HTTP, api_key: nil, limit: 200)
        @domain = domain.to_s.strip.downcase
        @http = http
        @api_key = api_key
        @limit = limit
      end

      def scan
        body = @http.fetch_text(url)
        return { domain: @domain, error: "Failed to query passive DNS" } unless body
        return { domain: @domain, error: body.strip } if error_body?(body)

        hosts = parse(body)
        {
          domain: @domain,
          count: hosts.size,
          hosts: hosts.first(@limit),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      private

      def url
        base = "#{ENDPOINT}?q=#{@domain}"
        @api_key ? "#{base}&apikey=#{@api_key}" : base
      end

      def error_body?(body)
        body.match?(/error|API count exceeded|no records|invalid/i) && !body.include?(",")
      end

      def parse(body)
        body.each_line.map do |line|
          host = line.split(",").first.to_s.strip
          host unless host.empty?
        end.compact.uniq.sort
      end
    end
  end
end
