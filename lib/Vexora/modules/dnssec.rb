# frozen_string_literal: true

require "Vexora/modules/dnssec/scanner"

module Vexora
  module Modules
    # DNSSEC posture module.
    class Dnssec < Vexora::Module
      describe "dnssec",
               "Check whether the domain publishes DNSSEC records (DNSKEY / DS).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain to query", required: true
      option "TIMEOUT", description: "DNS query timeout in seconds", default: 5

      def run
        result = Vexora::Dnssec::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
