# frozen_string_literal: true

require "Vexora/modules/http_methods/scanner"

module Vexora
  module Modules
    # HTTP method enumeration module.
    class HttpMethods < Vexora::Module
      describe "http_methods",
               "Enumerate allowed HTTP methods (OPTIONS/TRACE/HEAD) and flag dangerous ones.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::HttpMethods::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
