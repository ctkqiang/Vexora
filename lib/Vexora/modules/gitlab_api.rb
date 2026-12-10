# frozen_string_literal: true

require "Vexora/modules/gitlab_api/scanner"

module Vexora
  module Modules
    # GitLab API v4 unauthenticated-access module.
    class GitlabApi < Vexora::Module
      describe "gitlab_api",
               "Probe the GitLab API v4 for endpoints that answer without authentication.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::GitlabApi::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
