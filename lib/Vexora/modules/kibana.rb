# frozen_string_literal: true

require "Vexora/modules/kibana/scanner"

module Vexora
  module Modules
    # Kibana exposure module.
    class Kibana < Vexora::Module
      describe "kibana",
               "Fingerprint Kibana, disclose its version from headers/API status, and check " \
               "whether spaces and saved objects answer without authentication.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Kibana URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::Kibana::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
