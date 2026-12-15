# frozen_string_literal: true

require "Vexora/modules/grafana/scanner"

module Vexora
  module Modules
    # Grafana exposure module.
    class Grafana < Vexora::Module
      describe "grafana",
               "Fingerprint Grafana, disclose its version, and check for anonymous access " \
               "to dashboards, datasources and users.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Grafana URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::Grafana::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
