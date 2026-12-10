# frozen_string_literal: true

require "Vexora/modules/well_known/scanner"

module Vexora
  module Modules
    # Well-known URI discovery module.
    class WellKnown < Vexora::Module
      describe "well_known",
               "Probe /.well-known/ URIs (security.txt, OIDC discovery, assetlinks) for metadata.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::WellKnown::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
