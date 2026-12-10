# frozen_string_literal: true

require "Vexora/modules/sensitive_paths/scanner"

module Vexora
  module Modules
    # Sensitive path discovery module.
    class SensitivePaths < Vexora::Module
      describe "sensitive_paths",
               "Probe for exposed sensitive files and administrative endpoints.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::SensitivePaths::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
