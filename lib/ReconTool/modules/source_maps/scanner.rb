# frozen_string_literal: true

require "uri"

require "ReconTool/page_scanner"

module ReconTool
  module SourceMaps
    # Finds `sourceMappingURL` references and reports the ones that are publicly
    # fetchable (which allows the original source to be recovered).
    class Scanner < ReconTool::PageScanner
      MITRE = %w[T1592.002 T1213].freeze

      SOURCE_MAP = %r{//[#@]\s*sourceMappingURL=([^\s'"]+)}.freeze

      def initialize(url, max_maps: 20, **options)
        super(url, **options)
        @max_maps = max_maps
      end

      def analyze(_response, resources)
        candidates = resources.flat_map do |resource|
          resource[:content].scan(SOURCE_MAP).flatten.map { |ref| resolve(ref, resource[:url]) }
        end.compact.uniq

        findings = candidates.first(@max_maps).map { |map_url| probe(map_url) }.compact

        {
          url: @url,
          referenced_maps: candidates.size,
          exposed_maps: findings.size,
          findings: findings
        }
      end

      private

      def resolve(reference, base_url)
        return nil if reference.start_with?("data:")

        URI.join(base_url, reference).to_s
      rescue URI::Error
        nil
      end

      def probe(map_url)
        response, = ReconTool::HTTP.fetch(map_url)
        return nil unless response && response.code.to_i == 200

        {
          type: "exposed_source_map",
          category: "source_maps",
          severity: "medium",
          description: "Source map is publicly accessible; original source may be recovered",
          map_url: map_url,
          bytes: response.body.to_s.bytesize,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
