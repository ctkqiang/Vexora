# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module ThirdParties
    # Maps the external domains a page pulls resources from.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1592.002"].freeze

      RESOURCE = /<(?:script|link|img|iframe|source)\b[^>]*\b(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>/i.freeze

      def analyze(_response, resources)
        groups = {}

        resources.each do |resource|
          domains_for(resource).each do |domain, reference|
            entry = groups[domain] ||= { domain: domain, references: [], sources: [] }
            entry[:references] << reference
            entry[:sources] << resource[:url]
          end
        end

        findings = groups.values.map { |entry| finding(entry) }

        {
          url: @url,
          third_party_domains: findings.size,
          findings: findings.sort_by { |entry| entry[:domain] }
        }
      end

      private

      def domains_for(resource)
        resource[:content].scan(RESOURCE).flatten.map do |reference|
          next nil if reference.empty? || reference.start_with?("data:", "#", "javascript:")

          absolute = ReconTool::HTTP.join(resource[:url], reference)
          next nil unless absolute

          uri = URI.parse(absolute)
          next nil if uri.host.nil? || uri.host == URI.parse(resource[:url]).host

          [uri.host, reference]
        rescue URI::Error
          nil
        end.compact
      end

      def finding(entry)
        {
          type: "third_party",
          category: "third_parties",
          domain: entry[:domain],
          occurrences: entry[:references].uniq.size,
          references: entry[:references].uniq.first(10),
          sources: entry[:sources].uniq,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
