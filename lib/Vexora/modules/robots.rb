# frozen_string_literal: true

require "Vexora/modules/robots/scanner"

module Vexora
  module Modules
    # robots.txt / sitemap analysis module.
    class Robots < Vexora::Module
      describe "robots",
               "Parse robots.txt and sitemap.xml for hidden paths and endpoint hints.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::Robots::Scanner.new(self["TARGET"], timeout: self["TIMEOUT"].to_i).scan
        result
      end
    end
  end
end
