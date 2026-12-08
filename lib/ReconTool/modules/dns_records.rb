# frozen_string_literal: true

require "ReconTool/modules/dns_records/scanner"

module ReconTool
  module Modules
    # DNS records reconnaissance module.
    class DnsRecords < ReconTool::Module
      describe "dns_records",
               "Collect DNS records (A, AAAA, MX, NS, TXT, CNAME) and the SPF/DMARC posture.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain to query", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true

      def run
        result = ReconTool::Dns::Scanner.new(ReconTool::HTTP.host(self["TARGET"])).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
