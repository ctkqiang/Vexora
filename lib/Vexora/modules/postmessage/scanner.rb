# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module Postmessage
    # Inventories message event listeners and postMessage calls. Listeners that
    # do not validate `event.origin`, and calls that use a wildcard target
    # origin, are reported for triage.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze
      CONTEXT = 1200
      MAX_PER_RESOURCE = 25

      LISTENER = /addEventListener\s*\(\s*["']message["']\s*,/i.freeze
      ONMESSAGE = /\b(?:window|self)?\.?onmessage\s*=/i.freeze
      ORIGIN_CHECK = /\b(?:event|e|evt|msg|message|ev)\.origin\b|\borigin\s*(?:===|!==|==|!=|\.includes\s*\()/i.freeze
      WILDCARD_CALL = /\.postMessage\s*\(\s*[^;]{0,800}?,\s*["']\*["']\s*\)/im.freeze
      WILDCARD_OPTION = /targetOrigin\s*:\s*["']\*["']/i.freeze

      def analyze(_response, resources)
        listeners = resources.flat_map { |resource| listeners_for(resource) }
        wildcards = resources.flat_map { |resource| wildcard_matches(resource) }

        findings = listeners.reject { |listener| listener[:origin_checked] }
                            .map { |listener| listener_finding(listener) }
        findings.concat(wildcards.map { |match| wildcard_finding(match) })

        {
          url: @url,
          listeners: listeners.size,
          origin_checked: listeners.count { |listener| listener[:origin_checked] },
          wildcard_targets: wildcards.size,
          findings: findings,
          summary: summarize(findings)
        }
      end

      private

      def listeners_for(resource)
        content = resource[:content].to_s
        records = []

        [LISTENER, ONMESSAGE].each do |pattern|
          content.to_enum(:scan, pattern).each do
            break if records.size >= MAX_PER_RESOURCE

            match = Regexp.last_match
            offset = match.begin(0)
            records << {
              source: resource[:url],
              line: Vexora::HTTP.line_number(content, offset),
              evidence: excerpt(content, offset),
              origin_checked: origin_checked?(content, match.end(0))
            }
          end
        end

        records
      end

      # Looks for an origin comparison in the inline handler and, when the
      # handler is a named reference, in its definition within the same file.
      def origin_checked?(content, offset)
        window = content[offset, CONTEXT].to_s
        return true if window.match?(ORIGIN_CHECK)

        name = window[/\A\s*([A-Za-z_$][\w$]*)/, 1]
        return false unless name
        return false if %w[function async].include?(name)

        definition_pattern = /
          \b(?:function\s+#{Regexp.escape(name)}\b |
          (?:const|let|var)\s+#{Regexp.escape(name)}\s*= |
          \b#{Regexp.escape(name)}\s*=\s*(?:function|\()
        )/x
        definition = content.index(definition_pattern, 0)
        return false unless definition

        content[definition, CONTEXT + 300].to_s.match?(ORIGIN_CHECK)
      end

      def wildcard_matches(resource)
        content = resource[:content].to_s
        seen = {}
        matches = []

        [WILDCARD_CALL, WILDCARD_OPTION].each do |pattern|
          content.to_enum(:scan, pattern).each do
            break if matches.size >= MAX_PER_RESOURCE

            match = Regexp.last_match
            line = Vexora::HTTP.line_number(content, match.begin(0))
            key = [pattern.source, line]

            next if seen[key]

            seen[key] = true
            matches << {
              source: resource[:url],
              line: line,
              evidence: match[0].to_s[0, 120]
            }
          end
        end

        matches
      end

      def listener_finding(listener)
        {
          type: "message_listener_without_origin_check",
          category: "postmessage",
          severity: "medium",
          source: listener[:source],
          line: listener[:line],
          evidence: listener[:evidence],
          description: "A message event listener does not validate event.origin",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def wildcard_finding(match)
        {
          type: "postmessage_wildcard_target",
          category: "postmessage",
          severity: "low",
          source: match[:source],
          line: match[:line],
          evidence: match[:evidence],
          description: "postMessage uses a wildcard target origin (*)",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def excerpt(content, offset)
        content[offset, 140].to_s.split("\n").first.to_s.strip
      end

      def summarize(findings)
        by_severity = Hash.new(0)
        by_type = Hash.new(0)

        findings.each do |finding|
          by_severity[finding[:severity]] += 1
          by_type[finding[:type]] += 1
        end

        { total: findings.size, by_severity: by_severity, by_type: by_type }
      end
    end
  end
end
