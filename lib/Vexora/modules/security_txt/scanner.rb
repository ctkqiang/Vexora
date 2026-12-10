# frozen_string_literal: true

require "time"

require "Vexora/http"

module Vexora
  module SecurityTxt
    # Locates and parses an RFC 9116 security.txt file. Reports the contact,
    # policy and canonical metadata, and flags expired or incomplete records.
    class Scanner
      MITRE = ["T1596"].freeze
      PATHS = ["/.well-known/security.txt", "/security.txt"].freeze
      FIELD = /\A([A-Za-z0-9_-]+)\s*:\s*(.*)\z/.freeze
      EXPIRING_SOON = 30 * 24 * 60 * 60

      def initialize(url, http: Vexora::HTTP, timeout: 10, now: Time.now)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @now = now
      end

      def scan
        location, body = find_document
        return { url: @base, error: "No security.txt found" } unless body

        fields = parse(body)
        findings = findings_for(location, fields)

        {
          url: @base,
          security_txt_url: location,
          fields: fields,
          contacts: fields["contact"] || [],
          expires: fields["expires"]&.first,
          policy: fields["policy"]&.first,
          canonical: fields["canonical"]&.first,
          findings: findings,
          summary: summarize(fields, findings)
        }
      end

      private

      def find_document
        PATHS.each do |path|
          target = Vexora::HTTP.join(@base, path)
          next unless target

          response, final_url = @http.fetch(target, max_redirects: 5)
          next unless response && response.code.to_i == 200

          body = response.body.to_s.strip
          return [final_url || target, body] unless body.empty?
        end

        [nil, nil]
      end

      def parse(body)
        fields = {}

        body.each_line do |line|
          stripped = line.strip
          next if stripped.empty? || stripped.start_with?("#")

          match = FIELD.match(stripped)
          next unless match

          (fields[match[1].downcase] ||= []) << match[2].strip
        end

        fields
      end

      def findings_for(location, fields)
        findings = []

        if Array(fields["contact"]).empty?
          findings << finding("security_txt_missing_contact", "medium",
                              "security.txt has no Contact field")
        end

        if Array(fields["expires"]).empty?
          findings << finding("security_txt_missing_expires", "medium",
                              "security.txt has no Expires field")
        else
          findings.concat(expiry_findings(fields["expires"].first))
        end

        if location.to_s.start_with?("http://")
          findings << finding("security_txt_insecure_transport", "low",
                              "security.txt was retrieved over plain HTTP")
        end

        canonical = fields["canonical"]&.first
        if canonical && Vexora::HTTP.host(canonical) != Vexora::HTTP.host(@base)
          findings << finding("security_txt_canonical_mismatch", "low",
                              "security.txt canonical URL points at a different host")
        end

        findings
      end

      def expiry_findings(value)
        expires = Time.parse(value)
        return [finding("security_txt_expired", "medium", "security.txt has expired")] if expires < @now

        if expires < @now + EXPIRING_SOON
          return [finding("security_txt_expiring_soon", "low",
                          "security.txt expires within 30 days")]
        end

        []
      rescue ArgumentError
        [finding("security_txt_invalid_expires", "low", "security.txt has an invalid Expires value")]
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "security_txt",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def summarize(fields, findings)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          fields: fields.size,
          contacts: Array(fields["contact"]).size,
          findings: findings.size,
          by_severity: by_severity
        }
      end
    end
  end
end
