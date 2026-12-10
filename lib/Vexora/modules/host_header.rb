# frozen_string_literal: true

require "Vexora/modules/host_header/scanner"

module Vexora
  module Modules
    # Host header injection detection module.
    class HostHeader < Vexora::Module
      describe "host_header",
               "Send spoofed Host / forwarding headers and detect reflection (host header injection).",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::HostHeader::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
