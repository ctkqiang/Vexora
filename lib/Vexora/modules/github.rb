# frozen_string_literal: true

require "Vexora/modules/github/scanner"

module Vexora
  module Modules
    # GitHub reconnaissance module.
    #
    # Enumerates a GitHub organization, user or repository through the public
    # API and reports repository metadata, workflows and security posture.
    class Github < Vexora::Module
      describe "github",
               "Enumerate a GitHub organization or repository: public repos, workflows and security posture.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "GitHub organization, repository or URL",
             required: true

      option "TOKEN",
             description: "GitHub token (defaults to GITHUB_TOKEN)",
             default: nil

      option "MAX_REPOS",
             description: "Maximum number of repositories to describe",
             default: 100

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        Vexora::Github::Scanner.new(
          self["TARGET"],
          token: blank_to_nil(self["TOKEN"]),
          max_repos: self["MAX_REPOS"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan
      end

      private

      def blank_to_nil(value)
        value.to_s.strip.empty? ? nil : value.to_s
      end
    end
  end
end
