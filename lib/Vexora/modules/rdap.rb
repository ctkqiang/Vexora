# frozen_string_literal: true

require "Vexora/modules/rdap/scanner"

module Vexora
  module Modules
    # RDAP registration intelligence module.
    #
    # Looks up a domain or IP address in the Registration Data Access Protocol
    # and reports the registrar, lifecycle dates, statuses and nameservers.
    class Rdap < Vexora::Module
      describe "rdap",
               "Look up domain and IP registration data (registrar, dates, statuses, nameservers).",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Domain, IP or URL to look up",
             required: true

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        result = Vexora::Rdap::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan

        result
      end
    end
  end
end
