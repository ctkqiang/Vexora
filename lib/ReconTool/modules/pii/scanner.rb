# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module Pii
    # Harvests email addresses and phone numbers from page markup and scripts.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1589.002"].freeze

      EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.freeze
      PHONE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{2,4}/.freeze

      def analyze(_response, resources)
        emails = harvest(resources, EMAIL) { |value| value }
        phones = harvest(resources, PHONE) { |value| digits(value) }

        findings = emails + phones

        {
          url: @url,
          emails: emails.size,
          phones: phones.size,
          findings: findings
        }
      end

      private

      def harvest(resources, pattern)
        results = []
        seen = {}

        resources.each do |resource|
          resource[:content].to_enum(:scan, pattern).each do
            match = Regexp.last_match
            value = yield(match[0])
            next unless valid?(pattern, value)
            next if seen[value]

            seen[value] = true
            results << {
              type: pattern.equal?(EMAIL) ? "email" : "phone",
              category: "pii",
              value: value,
              source: resource[:url],
              line: ReconTool::HTTP.line_number(resource[:content], match.begin(0)),
              mitre: ReconTool::Mitre.techniques(MITRE)
            }
          end
        end

        results
      end

      def valid?(pattern, value)
        return value.include?(".") && !value.end_with?(".png", ".jpg", ".gif", ".css", ".js") if pattern.equal?(EMAIL)

        count = digits(value).length
        count.between?(8, 15)
      end

      def digits(value)
        value.gsub(/\D/, "")
      end
    end
  end
end
