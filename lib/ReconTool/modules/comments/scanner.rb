# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module Comments
    # Surfaces developer comments that leak internal information.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1592.002"].freeze

      HTML_COMMENT = /<!--(.*?)-->/m.freeze
      JS_BLOCK = %r{/\*(.*?)\*/}m.freeze
      JS_LINE = %r{//[^\n]*}.freeze

      INTERESTING = /TODO|FIXME|HACK|XXX|BUG|NOTE|password|passwd|secret|api[_-]?key|token|
                     internal|staging|debug|localhost|127\.0\.0\.1|\.local\b|\.internal\b/xi.freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          interesting_comments: findings.size,
          findings: findings
        }
      end

      private

      def resource_findings(resource)
        comments(resource[:content]).map do |comment|
          next nil unless comment.match?(INTERESTING)

          {
            type: "interesting_comment",
            category: "comments",
            evidence: comment.strip[0, 200],
            source: resource[:url],
            mitre: ReconTool::Mitre.techniques(MITRE)
          }
        end.compact
      end

      def comments(content)
        matches = []
        matches.concat(content.scan(HTML_COMMENT).flatten)
        matches.concat(content.scan(JS_BLOCK).flatten)
        matches.concat(content.scan(JS_LINE).flatten.map { |line| line.sub(%r{\A//}, "") })
        matches.map(&:strip).reject(&:empty?).uniq
      end
    end
  end
end
