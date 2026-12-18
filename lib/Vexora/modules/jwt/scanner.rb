# frozen_string_literal: true

require "json"

require "Vexora/page_scanner"

module Vexora
  module Jwt
    # Finds JWTs and decodes their header and claims (the signature is never
    # stored). Unlike the `secrets` module, which only matches a token, this
    # module explains what the token grants.
    class Scanner < Vexora::PageScanner
      MITRE = %w[T1528 T1552.001].freeze

      TOKEN = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/.freeze
      MAX_TOKENS = 50
      SENSITIVE_CLAIMS = /email|name|phone|sub\z|user|login/i.freeze

      def analyze(_response, resources)
        findings = []
        seen = {}

        resources.each do |resource|
          findings.concat(findings_in(resource, seen))
          break if findings.size >= MAX_TOKENS
        end

        {
          url: @url,
          tokens: findings.size,
          findings: findings
        }
      end

      private

      def findings_in(resource, seen)
        results = []
        content = resource[:content]

        content.to_enum(:scan, TOKEN).each do
          break if results.size >= MAX_TOKENS

          match = Regexp.last_match
          token = match[0]
          next if seen[token]

          seen[token] = true
          finding = analyze_token(token, resource, match.begin(0))
          results << finding if finding
        end

        results
      end

      def analyze_token(token, resource, offset)
        header = decode(token.split(".")[0])
        return nil unless header

        payload = decode(token.split(".")[1])
        issues = issues_for(header, payload)

        {
          type: "json_web_token",
          category: "jwt",
          severity: issues.empty? ? "low" : "medium",
          algorithm: header["alg"],
          claims: @redact ? redact(payload) : payload,
          signature: @redact ? "[redacted]" : token.split(".")[2].to_s,
          issues: issues,
          source: resource[:url],
          line: Vexora::HTTP.line_number(resource[:content], offset),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def decode(segment)
        return nil if segment.nil? || segment.empty?

        padded = segment.tr("-_", "+/")
        padded += "=" * ((4 - (padded.length % 4)) % 4)
        JSON.parse(padded.unpack1("m"))
      rescue JSON::ParserError
        nil
      end

      def issues_for(header, payload)
        issues = []
        issues << "alg is 'none' (unsigned token)" if header["alg"].to_s.casecmp("none").zero?
        if payload
          issues << "No exp claim" unless payload.key?("exp")
          issues << "Token is expired" if expired?(payload)
        end
        issues
      end

      def expired?(payload)
        payload["exp"].is_a?(Numeric) && Time.now.to_i > payload["exp"]
      end

      def redact(payload)
        return nil unless payload.is_a?(Hash)

        payload.each_with_object({}) do |(key, value), acc|
          acc[key] = key.match?(SENSITIVE_CLAIMS) ? "[redacted]" : value
        end
      end
    end
  end
end
