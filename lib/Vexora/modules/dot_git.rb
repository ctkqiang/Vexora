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

      def run
        result = Vexora::DotGit::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
