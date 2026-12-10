# frozen_string_literal: true

require "Vexora/modules/redirects/scanner"

module Vexora
  module Modules
    # Redirect chain analysis module.
    class Redirects < Vexora::Module
      describe "redirects",
               "Follow the redirect chain and flag HTTP hops, external redirects and long chains.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "MAX_HOPS", description: "Maximum number of redirects to follow", default: 10
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::Redirects::Scanner.new(
          self["TARGET"],
          max_hops: self["MAX_HOPS"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
