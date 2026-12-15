# frozen_string_literal: true

require "Vexora/modules/questdb/scanner"

module Vexora
  module Modules
    # QuestDB exposure module.
    class Questdb < Vexora::Module
      describe "questdb",
               "Detect a QuestDB HTTP console/API (default port 9000), disclose its version, " \
               "and check whether /exec allows an unauthenticated read-only SELECT 1.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target host or URL (e.g. 127.0.0.1 or http://127.0.0.1:9000)",
             required: true
      option "PORT",
             description: "Port used when TARGET has no explicit port",
             default: 9000
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::Questdb::Scanner.new(
          self["TARGET"],
          port: self["PORT"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
