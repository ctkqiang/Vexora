# frozen_string_literal: true

require "Vexora/modules/secrets/scanner"

module Vexora
  module Modules
    # Secrets reconnaissance module.
    #
    # Scans a target page (and its same-origin linked scripts) for exposed
    # secrets and credentials. Values are returned verbatim unless REDACT is set.
    class Secrets < Vexora::Module
      describe "secrets",
               "Scan a target page and its same-origin scripts for exposed secrets and credentials.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "MAX_REDIRECTS",
             description: "Maximum number of redirects to follow",
             default: 5

      option "SCAN_SCRIPTS",
             description: "Fetch and scan same-origin linked scripts (true/false)",
             default: true

      option "MAX_SCRIPTS",
             description: "Maximum number of same-origin scripts to fetch",
             default: 25

      option "REDACT",
             description: "Mask matched values in output (true/false)",
             default: false

      def run
        scanner = Vexora::Secrets::Scanner.new(
          self["TARGET"],
          max_redirects: self["MAX_REDIRECTS"].to_i,
          max_scripts: self["MAX_SCRIPTS"].to_i,
          scan_scripts: truthy?(self["SCAN_SCRIPTS"]),
          redact: truthy?(self["REDACT"])
        )

        scanner.scan
      end

      private

      def truthy?(value)
        %w[1 true yes y on].include?(value.to_s.strip.downcase)
      end
    end
  end
end
