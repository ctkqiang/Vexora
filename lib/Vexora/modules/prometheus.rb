# frozen_string_literal: true

require "Vexora/modules/prometheus/scanner"

module Vexora
  module Modules
    # Prometheus exposure module.
    class Prometheus < Vexora::Module
      describe "prometheus",
               "Fingerprint Prometheus and check whether its API exposes version info, " \
               "scrape configuration, active targets and alerting rules without auth.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Prometheus URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::Prometheus::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
