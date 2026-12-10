# frozen_string_literal: true

require "Vexora/modules/gitlab_ci/scanner"

module Vexora
  module Modules
    # Exposed .gitlab-ci.yml detection module.
    class GitlabCi < Vexora::Module
      describe "gitlab_ci",
               "Detect an exposed .gitlab-ci.yml and summarise the jobs, includes and variables it leaks.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::GitlabCi::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
