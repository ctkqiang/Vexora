# frozen_string_literal: true

require "Vexora/modules/subdomain_takeover/scanner"

module Vexora
  module Modules
    # Subdomain takeover detection module.
    class SubdomainTakeover < Vexora::Module
      describe "subdomain_takeover",
               "Resolve the CNAME chain and flag dangling records pointing at claimable services.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to check", required: true
      def run
        result = Vexora::SubdomainTakeover::Scanner.new(Vexora::HTTP.host(self["TARGET"])).scan
        result
      end
    end
  end
end
