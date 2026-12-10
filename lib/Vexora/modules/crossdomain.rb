# frozen_string_literal: true

require "Vexora/modules/crossdomain/scanner"

module Vexora
  module Modules
    # Cross-domain policy reconnaissance module.
    #
    # Fetches the legacy Flash (`crossdomain.xml`) and Silverlight
    # (`clientaccesspolicy.xml`) policy documents and reports wildcard grants
    # that let any origin read responses from the host.
    class Crossdomain < Vexora::Module
      describe "crossdomain",
               "Fetch crossdomain.xml / clientaccesspolicy.xml and flag wildcard cross-domain grants.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        result = Vexora::Crossdomain::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan

        result
      end
    end
  end
end
