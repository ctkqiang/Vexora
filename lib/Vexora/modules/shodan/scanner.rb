# frozen_string_literal: true

require "json"
require "resolv"

require "Vexora/http"

module Vexora
  module Shodan
    # Looks up a host on Shodan and surfaces open ports and known CVEs.
    class Scanner
      MITRE = ["T1596", "T1596.005", "T1590.005"].freeze
      ENDPOINT = "https://api.shodan.io/shodan/host"

      def initialize(target, http: Vexora::HTTP, api_key: nil)
        @target = target.to_s.strip
        @http = http
        @api_key = api_key || ENV["SHODAN_API_KEY"]
      end

      def scan
        return { target: @target, error: "Shodan API key required (set SHODAN_API_KEY)" } if blank?

        ip = resolve
        return { target: @target, error: "Could not resolve host" } unless ip

        body = @http.fetch_text("#{ENDPOINT}/#{ip}?key=#{@api_key}")
        return { target: @target, error: "Failed to query Shodan" } unless body

        parsed = JSON.parse(body)
        return { target: @target, ip: ip, error: parsed["error"] } if parsed["error"]

        describe(parsed, ip)
      rescue JSON::ParserError
        { target: @target, error: "Invalid Shodan response" }
      end

      private

      def blank?
        @api_key.to_s.strip.empty?
      end

      def resolve
        return @target if @target.match?(/\A\d{1,3}(?:\.\d{1,3}){3}\z/)

        Resolv.getaddress(@target)
      rescue StandardError
        nil
      end

      def describe(parsed, ip)
        vulns = Array(parsed["vulns"]).map { |entry| entry.is_a?(String) ? entry : entry.to_s }

        {
          target: @target,
          ip: ip,
          ports: parsed["ports"],
          hostnames: parsed["hostnames"],
          org: parsed["org"],
          isp: parsed["isp"],
          os: parsed["os"],
          vulns: vulns,
          findings: vulns.map { |cve| finding(cve) },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def finding(cve)
        {
          type: "known_cve",
          category: "shodan",
          severity: "high",
          cve: cve,
          description: "Shodan reports #{cve} against this host",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
