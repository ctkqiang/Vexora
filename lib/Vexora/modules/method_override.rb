# frozen_string_literal: true

require "Vexora/modules/method_override/scanner"

module Vexora
  module Modules
    # HTTP method override detection module.
    class MethodOverride < Vexora::Module
      describe "method_override",
               "Detect servers that honour X-HTTP-Method-Override (method override abuse).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::MethodOverride::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
