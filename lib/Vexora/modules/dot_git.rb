# frozen_string_literal: true

require "Vexora/modules/dot_git/scanner"

module Vexora
  module Modules
    # Exposed .git directory detection module.
    class DotGit < Vexora::Module
      describe "dot_git",
               "Detect an exposed /.git/ directory and report the artefacts that leak the repository.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10
      option "REDACT",
             description: "Mask credentials embedded in remote URLs (true/false)",
             default: false

      def run
        Vexora::DotGit::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i,
          redact: truthy?(self["REDACT"])
        ).scan
      end

      private

      def truthy?(value)
        %w[1 true yes y on].include?(value.to_s.strip.downcase)
      end
    end
  end
end
