# frozen_string_literal: true

require "Vexora/modules/favicon/scanner"

module Vexora
  module Modules
    # Favicon fingerprinting module.
    class Favicon < Vexora::Module
      describe "favicon",
               "Fetch the favicon and compute hashes (Shodan-style mmh3, MD5, SHA256) for pivoting.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "FAVICON_PATH", description: "Path to the favicon", default: "/favicon.ico"

      def run
        result = Vexora::Favicon::Scanner.new(
          self["TARGET"],
          path: self["FAVICON_PATH"].to_s
        ).scan
        result
      end
    end
  end
end
