# frozen_string_literal: true

require "ReconTool/modules/http_methods/scanner"

module ReconTool
  module Modules
    # HTTP method enumeration module.
    class HttpMethods < ReconTool::Module
      describe "http_methods",
               "Enumerate allowed HTTP methods (OPTIONS/TRACE/HEAD) and flag dangerous ones.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = ReconTool::HttpMethods::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end
  end
end
