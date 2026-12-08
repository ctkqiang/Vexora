# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module Sri
    # Finds cross-origin scripts/stylesheets that lack an integrity attribute.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1195.002"].freeze

      TAG = /<(script|link)\b([^>]*)>/i.freeze
      ATTRIBUTE = /([\w-]+)\s*=\s*["']([^"']*)["']/.freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          findings: findings
        }
      end

      private

      def resource_findings(resource)
        resource[:content].scan(TAG).map do |tag, attributes_raw|
          attributes = attributes_of(attributes_raw)
          next nil unless relevant?(tag, attributes)
          next nil if attributes.key?("integrity")

          reference = attributes["src"] || attributes["href"]
          next nil if reference.to_s.empty? || reference.start_with?("data:")
          next nil if ReconTool::HTTP.same_origin?(ReconTool::HTTP.join(resource[:url], reference), resource[:url])

          finding(tag, reference, resource[:url])
        end.compact
      end

      def relevant?(tag, attributes)
        return attributes.key?("src") if tag.casecmp("script").zero?

        attributes["rel"].to_s.downcase.include?("stylesheet")
      end

      def attributes_of(raw)
        raw.scan(ATTRIBUTE).each_with_object({}) do |(name, value), acc|
          acc[name.to_s.downcase] = value
        end
      end

      def finding(tag, reference, source)
        {
          type: "missing_sri",
          category: "supply_chain",
          severity: "low",
          description: "Cross-origin #{tag.downcase} is loaded without a Subresource Integrity hash",
          resource: reference,
          source: source,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
