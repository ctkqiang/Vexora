# frozen_string_literal: true

require "Vexora/modules/zone_transfer/scanner"

module Vexora
  module Modules
    # DNS zone transfer (AXFR) module.
    class ZoneTransfer < Vexora::Module
      describe "zone_transfer",
               "Attempt an AXFR against the domain's nameservers to detect an open zone transfer.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain to test", required: true
      option "TIMEOUT", description: "Connection timeout in seconds", default: 10

      def run
        result = Vexora::ZoneTransfer::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
