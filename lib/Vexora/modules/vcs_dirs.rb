# frozen_string_literal: true

require "Vexora/modules/vcs_dirs/scanner"

module Vexora
  module Modules
    # Version-control metadata exposure module.
    class VcsDirs < Vexora::Module
      describe "vcs_dirs",
               "Probe for exposed Subversion, Mercurial, Bazaar, CVS and Darcs metadata " \
               "directories; use dot_git for Git.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::VcsDirs::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
