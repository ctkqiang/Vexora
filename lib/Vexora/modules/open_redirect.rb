# frozen_string_literal: true

require "Vexora/modules/open_redirect/scanner"

module Vexora
  module Modules
    # Open redirect detection module.
    class OpenRedirect < Vexora::Module
      describe "open_redirect",
               "Test common redirect parameters for open-redirect behaviour.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::OpenRedirect::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
