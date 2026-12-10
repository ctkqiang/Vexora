# frozen_string_literal: true

require "Vexora/modules/wordpress/scanner"

module Vexora
  module Modules
    # WordPress reconnaissance module.
    #
    # Fingerprints WordPress, inventories themes and plugins, and probes the
    # REST API, XML-RPC, readme and author surfaces for exposed metadata.
    class Wordpress < Vexora::Module
      describe "wordpress",
               "Fingerprint WordPress and enumerate REST API, XML-RPC, readme and author surfaces.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      option "MAX_REDIRECTS",
             description: "Maximum number of redirects to follow",
             default: 5

      def run
        Vexora::Wordpress::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i,
          max_redirects: self["MAX_REDIRECTS"].to_i
        ).scan
      end
    end
  end
end
