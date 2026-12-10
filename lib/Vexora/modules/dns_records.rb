# frozen_string_literal: true

require "Vexora/modules/dns_records/scanner"

module Vexora
  module Modules
    # DNS records reconnaissance module.
    class DnsRecords < Vexora::Module
      describe "dns_records",
               "Collect DNS records (A, AAAA, MX, NS, TXT, CNAME) and the SPF/DMARC posture.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain to query", required: true
      def run
        result = Vexora::Dns::Scanner.new(Vexora::HTTP.host(self["TARGET"])).scan
        result
      end
    end
  end
end
