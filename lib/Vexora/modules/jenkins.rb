# frozen_string_literal: true

require "Vexora/modules/jenkins/scanner"

module Vexora
  module Modules
    # Jenkins reconnaissance module.
    #
    # Fingerprints a Jenkins instance and probes the API, login, manage and
    # script-console surfaces for unauthenticated access.
    class Jenkins < Vexora::Module
      describe "jenkins",
               "Fingerprint Jenkins and probe the API, login, manage and script-console surfaces.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      option "MAX_REDIRECTS",
             description: "Maximum number of redirects to follow",
             default: 5

      def run
        Vexora::Jenkins::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i,
          max_redirects: self["MAX_REDIRECTS"].to_i
        ).scan
      end
    end
  end
end
