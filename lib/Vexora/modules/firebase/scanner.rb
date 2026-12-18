# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module Firebase
    # Detects Firebase configuration blocks. The API key is expected to be
    # public; the risk depends on the project's security rules, so the finding
    # points the owner at verification rather than asserting a vulnerability.
    class Scanner < Vexora::PageScanner
      MITRE = %w[T1078.004 T1530].freeze

      PATTERNS = {
        "apiKey" => /apiKey\s*[:=]\s*["'](AIza[0-9A-Za-z\-_]{35})["']/,
        "authDomain" => /authDomain\s*[:=]\s*["']([^"']+\.firebaseapp\.com)["']/,
        "databaseURL" => %r{databaseURL\s*[:=]\s*["'](https?://[^"']+)["']},
        "storageBucket" => /storageBucket\s*[:=]\s*["']([^"']+\.(?:appspot\.com|firebasestorage\.app))["']/,
        "projectId" => /projectId\s*[:=]\s*["']([^"']+)["']/,
        "messagingSenderId" => /messagingSenderId\s*[:=]\s*["']([^"']+)["']/
      }.freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          detected: !findings.empty?,
          findings: findings,
          note: "Firebase API keys are public by design; verify Realtime Database / Storage rules before reporting."
        }
      end

      private

      def resource_findings(resource)
        PATTERNS.map do |key, pattern|
          value = resource[:content][pattern, 1]
          next nil unless value

          {
            type: "firebase_config",
            category: "cloud",
            key: key,
            value: @redact ? redact(key, value) : value,
            source: resource[:url],
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end.compact
      end

      def redact(key, value)
        return value if key != "apiKey" || value.length <= 8

        "#{value[0, 4]}#{"*" * (value.length - 6)}#{value[-2, 2]}"
      end
    end
  end
end
