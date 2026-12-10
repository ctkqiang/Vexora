# frozen_string_literal: true

require "Vexora/modules/subdomains/scanner"

module Vexora
  module Modules
    # Subdomain enumeration module (certificate transparency).
    class Subdomains < Vexora::Module
      describe "subdomains",
               "Enumerate subdomains from certificate transparency logs (crt.sh).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain or URL to enumerate", required: true
      option "LIMIT", description: "Maximum number of subdomains to return", default: 200

      def run
        result = Vexora::Subdomains::Scanner.new(
          Vexora::HTTP.host(self["TARGET"]),
          limit: self["LIMIT"].to_i
        ).scan
        result
      end
    end
  end
end
