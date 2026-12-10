# frozen_string_literal: true

require "Vexora/modules/cert_transparency/scanner"

module Vexora
  module Modules
    # Certificate transparency analysis module.
    class CertTransparency < Vexora::Module
      describe "cert_transparency",
               "Query certificate transparency logs for issuers, validity windows and SANs.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to query", required: true
      option "LIMIT", description: "Maximum number of names to return", default: 200

      def run
        result = Vexora::CertTransparency::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          limit: self["LIMIT"].to_i
        ).scan
        result
      end
    end
  end
end
