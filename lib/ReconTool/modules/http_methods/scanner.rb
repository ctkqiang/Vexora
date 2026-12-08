# frozen_string_literal: true

require "ReconTool/http"

module ReconTool
  module HttpMethods
    # Sends OPTIONS, TRACE and HEAD to enumerate supported methods.
    class Scanner
      MITRE = ["T1595.002"].freeze

      def initialize(url, timeout: 10)
        @url = ReconTool::HTTP.normalize(url)
        @timeout = timeout
      end

      def scan
        get = request(:get)
        return { url: @url, error: "Failed to retrieve page" } unless get

        options = request(:options)
        trace = request(:trace)
        head = request(:head)

        {
          url: @url,
          methods: {
            "GET" => status_of(get),
            "HEAD" => status_of(head),
            "OPTIONS" => status_of(options),
            "TRACE" => status_of(trace)
          },
          allow: options && options["allow"],
          findings: findings(options, trace)
        }
      end

      private

      def request(method)
        ReconTool::HTTP.request(@url, method: method, open_timeout: @timeout, read_timeout: @timeout)
      end

      def status_of(response)
        response ? response.code.to_i : nil
      end

      def findings(options, trace)
        results = []

        allow = options && options["allow"]
        if allow
          results << finding("options_allow", "low", "OPTIONS advertises allowed methods: #{allow}", allow: allow)
        end

        if trace && trace.code.to_i == 200
          results << finding("trace_enabled", "medium", "TRACE is enabled (Cross-Site Tracing risk)")
        end

        results
      end

      def finding(type, severity, description, allow: nil)
        result = {
          type: type,
          category: "http_methods",
          severity: severity,
          description: description,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
        result[:allow] = allow if allow
        result
      end
    end
  end
end
