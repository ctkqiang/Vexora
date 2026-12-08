# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module Cookies
    # Inspects Set-Cookie headers for missing or weak security attributes.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1539"].freeze

      def analyze(response, _resources)
        secure_transport = @url.start_with?("https://")
        raw = response.get_fields("set-cookie") || []

        findings = raw.map { |value| inspect_cookie(value, secure_transport) }.compact

        {
          url: @url,
          status_code: response.code.to_i,
          cookies: raw.size,
          findings: findings
        }
      end

      private

      def inspect_cookie(raw, secure_transport)
        name, *attributes = raw.split(";").map(&:strip)
        cookie_name = name.to_s.split("=", 2).first.to_s
        return nil if cookie_name.empty?

        flags = flag_hash(attributes)
        issues = cookie_issues(flags, secure_transport)
        return nil if issues.empty?

        {
          type: "insecure_cookie",
          category: "cookies",
          severity: "medium",
          cookie: cookie_name,
          description: "#{cookie_name}: #{issues.join("; ")}",
          issues: issues,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end

      def flag_hash(attributes)
        attributes.each_with_object({}) do |attribute, acc|
          key, value = attribute.split("=", 2)
          acc[key.to_s.downcase] = value
        end
      end

      def cookie_issues(flags, secure_transport)
        issues = []
        issues << "Missing Secure flag" if secure_transport && !flags.key?("secure")
        issues << "Missing HttpOnly flag" unless flags.key?("httponly")
        issues << "Missing SameSite attribute" unless flags.key?("samesite")

        if flags["samesite"].to_s.casecmp("none").zero? && !flags.key?("secure")
          issues << "SameSite=None without Secure"
        end

        issues << "Overly broad Domain attribute" if broad_domain?(flags["domain"])
        issues
      end

      def broad_domain?(domain)
        value = domain.to_s.strip
        !value.empty? && !value.include?(".")
      end
    end
  end
end
