# frozen_string_literal: true

require "Vexora/modules/security_txt/scanner"

module Vexora
  module Modules
    # security.txt reconnaissance module.
    #
    # Locates and parses the RFC 9116 security contact document, then flags
    # expired records, missing required fields and transport or canonical
    # mismatches.
    class SecurityTxt < Vexora::Module
      describe "security_txt",
               "Parse security.txt for contacts, expiry, policy and canonical metadata.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        result = Vexora::SecurityTxt::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan

        result
      end
    end
  end
end
