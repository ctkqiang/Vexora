# frozen_string_literal: true

# POC scanner used for testing for Datadog exposure in a system (white box testing).

require "net/http"
require "uri"

require "ReconTool/mitre"

module ReconTool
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

      # ATT&CK techniques each signature category maps to (see ReconTool::Mitre).
      MITRE = {
        rum_sdk: ["T1592.002"],
        logs_sdk: ["T1592.002"],
        session_replay: ["T1592.002"],
        intake_endpoints: ["T1592.002"],
        credentials: ["T1528", "T1592.002"],
        apm_headers: ["T1592.002"]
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

          next if matches.empty?

          findings[category] = {
            matches: matches,
            mitre: ReconTool::Mitre.techniques(MITRE[category])
          }
        end

        dd_headers = headers.select { |key, _value| key.downcase.start_with?("x-datadog") }

        unless dd_headers.empty?
          findings[:apm_headers] = {
            matches: dd_headers,
            mitre: ReconTool::Mitre.techniques(MITRE[:apm_headers])
          }
        end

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
        if limit.zero?
          warn "Too many redirects for #{url_str}"
          return nil
        end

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
