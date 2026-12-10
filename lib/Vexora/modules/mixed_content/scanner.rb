# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module MixedContent
    # Finds insecure http:// subresources referenced by an https:// page.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze

      REFERENCE = %r{<(?:script|link|img|iframe|source|audio|video|object|embed)\b[^>]*\b(?:src|href|data)\s*=\s*["'](http://[^"']+)["']}i.freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          secure_context: @url.start_with?("https://"),
          findings: findings
        }
      end

      private

      def resource_findings(resource)
        return [] unless resource[:url].to_s.start_with?("https://")

        resource[:content].scan(REFERENCE).flatten.uniq.map do |reference|
          {
            type: "mixed_content",
            category: "mixed_content",
            severity: "medium",
            description: "Insecure http:// resource loaded from an https:// page",
            resource: reference,
            source: resource[:url],
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end
      end
    end
  end
end
