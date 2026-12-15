# frozen_string_literal: true

require "uri"

require "Vexora/http"

module Vexora
  module OpenRedirect
    # Appends a canary value to common redirect parameters and reports any that
    # are reflected into a Location header.
    class Scanner
      MITRE = ["T1595.002"].freeze
      CANARY_HOST = "recon-tool-canary.example"
      CANARY = "https://#{CANARY_HOST}/"

      PARAMS = %w[
        url next redirect redirect_uri redirect_url return returnUrl return_to
        dest destination continue target r u link out go
      ].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        findings = PARAMS.map { |param| probe(param) }.compact

        {
          url: @url,
          probed: PARAMS.size,
          vulnerable: !findings.empty?,
          findings: findings
        }
      end

      private

      def probe(param)
        target = Vexora::HTTP.join(@url, "/?#{param}=#{URI.encode_www_form_component(CANARY)}")
        return nil unless target

        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response

        location = response["location"].to_s
        return nil unless location.include?(CANARY_HOST)

        {
          type: "open_redirect",
          category: "open_redirect",
          severity: "medium",
          parameter: param,
          location: location,
          status: response.code.to_i,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
