# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module DomSinks
    # Locates dangerous DOM sinks in JavaScript so they can be triaged as
    # potential DOM-XSS sources.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze
      MAX_PER_SINK = 25

      SINKS = [
        { type: "inner_html", severity: "medium", pattern: /\.(?:inner|outer)HTML\s*=/ },
        { type: "document_write", severity: "medium", pattern: /document\.write(?:ln)?\s*\(/ },
        { type: "eval", severity: "medium", pattern: /\beval\s*\(/ },
        { type: "insert_adjacent_html", severity: "medium", pattern: /insertAdjacentHTML\s*\(/ },
        { type: "dangerously_set_inner_html", severity: "medium", pattern: /dangerouslySetInnerHTML/ },
        { type: "function_constructor", severity: "medium", pattern: /new\s+Function\s*\(/ },
        { type: "string_timer", severity: "low", pattern: /(?:setTimeout|setInterval)\s*\(\s*["']/ },
        { type: "post_message", severity: "low", pattern: /\.postMessage\s*\(/ },
        { type: "location_assignment", severity: "low", pattern: /location(?:\.href)?\s*=\s*[^=]/ },
        { type: "javascript_uri", severity: "low", pattern: /["']javascript:[^"']*["']/ }
      ].freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          sinks: findings.size,
          findings: findings
        }
      end

      private

      def resource_findings(resource)
        SINKS.flat_map { |sink| occurrences(sink, resource) }
      end

      def occurrences(sink, resource)
        content = resource[:content]
        matches = []
        content.to_enum(:scan, sink[:pattern]).each do
          break if matches.size >= MAX_PER_SINK

          match = Regexp.last_match
          matches << {
            type: sink[:type],
            category: "dom_sinks",
            severity: sink[:severity],
            evidence: match[0].to_s[0, 120],
            source: resource[:url],
            line: Vexora::HTTP.line_number(content, match.begin(0)),
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end
        matches
      end
    end
  end
end
