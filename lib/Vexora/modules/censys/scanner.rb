# frozen_string_literal: true

require "base64"
require "json"
require "resolv"

require "Vexora/http"

module Vexora
  module Censys
    # Looks up a host on Censys (API v2) and lists the exposed services.
    class Scanner
      MITRE = ["T1596", "T1596.005", "T1590.005"].freeze
      ENDPOINT = "https://search.censys.io/api/v2/hosts"

      def initialize(target, http: Vexora::HTTP, api_id: nil, api_secret: nil)
        @target = target.to_s.strip
        @http = http
        @api_id = api_id || ENV["CENSYS_API_ID"]
        @api_secret = api_secret || ENV["CENSYS_API_SECRET"]
      end

      def scan
        return { target: @target, error: "Censys API credentials required" } if blank?

        ip = resolve
        return { target: @target, error: "Could not resolve host" } unless ip

        response = request(ip)
        return { target: @target, error: "Failed to query Censys" } unless response

        parse(response.body.to_s, ip)
      end

      private

      def blank?
        @api_id.to_s.strip.empty? || @api_secret.to_s.strip.empty?
      end

      def resolve
        return @target if @target.match?(/\A\d{1,3}(?:\.\d{1,3}){3}\z/)

        Resolv.getaddress(@target)
      rescue StandardError
        nil
      end

      def request(ip)
        @http.request("#{ENDPOINT}/#{ip}", headers: { "Authorization" => "Basic #{credentials}" })
      end

      def credentials
        Base64.strict_encode64("#{@api_id}:#{@api_secret}")
      end

      def parse(body, ip)
        parsed = JSON.parse(body)
        result = parsed["result"] || {}
        services = Array(result["services"]).map do |service|
          {
            port: service["port"],
            service: service["service_name"],
            transport: service["transport_protocol"]
          }
        end

        {
          target: @target,
          ip: ip,
          services: services,
          findings: [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue JSON::ParserError
        { target: @target, ip: ip, error: "Invalid Censys response" }
      end
    end
  end
end
