# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module VerboseErrors
    # Looks for error / debug output that leaks implementation details.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1592.002"].freeze

      SIGNATURES = [
        {
          type: "sql_error",
          severity: "medium",
          label: "SQL error",
          pattern: /SQL syntax.*?MySQL|Warning.*?\bmysqli?_|ORA-[0-9]{5}|SQLSTATE\[|PostgreSQL.*?ERROR/i
        },
        {
          type: "stack_trace",
          severity: "medium",
          label: "Stack trace",
          pattern: /Traceback \(most recent call last\)|Fatal error:\s+Uncaught|System\.[A-Za-z.]+Exception/
        },
        {
          type: "framework_debug",
          severity: "medium",
          label: "Framework debug page",
          pattern: /Whoops, looks like something went wrong|Rails\.root|DJANGO_SETTINGS_MODULE|DEBUG\s*=\s*True/i
        },
        {
          type: "php_warning",
          severity: "low",
          label: "PHP warning/notice",
          pattern: /(?:Warning|Notice|Deprecated|Fatal error):\s+.*?on line \d+/i
        },
        {
          type: "path_disclosure",
          severity: "low",
          label: "Filesystem path disclosure",
          pattern: %r{/var/www/|/home/[a-z0-9_]+/|[A-Z]:\\(?:inetpub|xampp|wamp)}i
        }
      ].freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          findings: findings
        }
      end

      private

      def resource_findings(resource)
        SIGNATURES.map do |signature|
          match = resource[:content][signature[:pattern]]
          next nil unless match

          {
            type: signature[:type],
            category: "verbose_errors",
            severity: signature[:severity],
            label: signature[:label],
            evidence: match.to_s[0, 160],
            source: resource[:url],
            line: ReconTool::HTTP.line_number(resource[:content], resource[:content].index(match).to_i),
            mitre: ReconTool::Mitre.techniques(MITRE)
          }
        end.compact
      end
    end
  end
end
