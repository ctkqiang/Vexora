#!/usr/bin/env ruby
# frozen_string_literal: true

# POC script used for testing for the Datadog exposure in a system (white box
# testing). Kept as a standalone reference; the supported scanner lives in
# lib/Vexora/modules/datadog/scanner.rb.

require "net/http"
require "uri"
require "json"

module Pentest
  module Datadog
    class Scanner
      SIGNATURES = {
        rum_sdk: [
          /datadog-rum(-v\d+)?\.js/i,
          /DD_RUM\.init/i,
          /window\.DD_RUM/i,
          %r{datadoghq\.com/rum}i
        ],
        logs_sdk: [
          /datadog-logs(-v\d+)?\.js/i,
          /DD_LOGS\.init/i,
          /window\.DD_LOGS/i
        ],
        session_replay: [
          /sessionReplaySampleRate/i,
          /startSessionReplayRecording/i
        ],
        intake_endpoints: [
          /browser-intake-datadoghq\.(com|eu)/i,
          /rum\.browser-intake-datadoghq/i,
          /logs\.browser-intake-datadoghq/i,
          /us3\.datadoghq\.com/i,
          /us5\.datadoghq\.com/i,
          /ap1\.datadoghq\.com/i
        ],
        credentials: [
          /clientToken\s*:\s*['"]([a-zA-Z0-9_-]+)['"]/,
          /applicationId\s*:\s*['"]([a-f0-9-]{36})['"]/i
        ]
      }.freeze

      def initialize(url, max_redirects: 5)
        @url = normalize_url(url)
        @max_redirects = max_redirects
      end

      def scan
        response = fetch(@url)

        unless response
          return {
            url: @url,
            error: "Failed to retrieve page"
          }
        end

        body = response.body.to_s.force_encoding("UTF-8")
        headers = response.each_header.to_h

        findings = {}

        SIGNATURES.each do |category, patterns|
          matches = patterns.flat_map { |regex| body.scan(regex).flatten }.uniq

          findings[category] = matches unless matches.empty?
        end

        dd_headers = headers.select { |key, _value| key.downcase.start_with?("x-datadog") }
        findings[:apm_headers] = dd_headers unless dd_headers.empty?

        {
          url: @url,
          status_code: response.code.to_i,
          datadog_detected: !findings.empty?,
          findings: findings
        }
      end

      private

      def normalize_url(url)
        url.start_with?("http://", "https://") ? url : "https://#{url}"
      end

      def fetch(url_str, limit = @max_redirects)
        raise "Too many requests attempt" if limit.zero?

        uri = URI.parse(url_str)

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (uri.scheme == "https")
        http.open_timeout = 10
        http.read_timeout = 15

        request = Net::HTTP::Get.new(uri.request_uri)
        request["User-Agent"] =
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " \
          "AppleWebKit/537.36 (KHTML, like Gecko) " \
          "Chrome/158.0.0.0 Safari/537.36"

        response = http.request(request)

        case response
        when Net::HTTPSuccess
          response
        when Net::HTTPRedirection
          location = response["location"]
          next_url = URI.join(url_str, location).to_s

          fetch(next_url, limit - 1)
        else
          warn "HTTP request error #{response.code} for #{url_str}"
          nil
        end
      rescue StandardError => e
        warn "HTTP request failed for #{url_str} : #{e.message}"
        nil
      end
    end
  end
end
