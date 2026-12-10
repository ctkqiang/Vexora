# frozen_string_literal: true

require "Vexora/modules/gitlab/scanner"

module Vexora
  module Modules
    # GitLab instance fingerprint / enumeration module.
    class Gitlab < Vexora::Module
      describe "gitlab",
               "Fingerprint a self-hosted GitLab instance and enumerate its unauthenticated surface.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::Gitlab::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
