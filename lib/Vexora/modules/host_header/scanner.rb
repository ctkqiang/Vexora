# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module HostHeader
    # Injects a canary host through common host/forwarding headers and reports
    # any reflection in the body or a Location header.
    class Scanner
      MITRE = ["T1595.002"].freeze
      CANARY = "recon-tool-canary.example"

      HEADERS = {
        "Host" => CANARY,
        "X-Forwarded-Host" => CANARY,
        "X-Host" => CANARY,
        "X-Forwarded-Server" => CANARY,
        "X-Original-URL" => "/admin"
      }.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        findings = HEADERS.map { |name, value| probe(name, value) }.compact

        {
          url: @url,
          probed: HEADERS.size,
          vulnerable: !findings.empty?,
          findings: findings
        }
      end

      private

      def probe(name, value)
        response = @http.request(@url, headers: { name => value }, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response

        return nil unless reflected?(response)

        {
          type: "host_header_injection",
          category: "host_header",
          severity: "medium",
          header: name,
          value: value,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def reflected?(response)
        response.body.to_s.include?(CANARY) || response["location"].to_s.include?(CANARY)
      end
    end
  end
end
