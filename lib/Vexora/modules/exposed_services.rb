# frozen_string_literal: true

require "Vexora/modules/exposed_services/scanner"

module Vexora
  module Modules
    # Exposed network services module.
    class ExposedServices < Vexora::Module
      describe "exposed_services",
               "Probe curated admin, database, cache and web service ports; fingerprint " \
               "HTTP services and flag unauthenticated Redis/Memcached/Elasticsearch/Docker surfaces.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target host or URL to scan", required: true
      option "PORTS",
             description: "Comma-separated TCP ports to probe (blank = curated default set)",
             default: nil
      option "TIMEOUT", description: "Per-port connection/probe timeout in seconds", default: 2

      def run
        Vexora::ExposedServices::Scanner.new(
          self["TARGET"],
          ports: blank_to_nil(self["PORTS"]),
          timeout: self["TIMEOUT"].to_i
        ).scan
      end

      private

      def blank_to_nil(value)
        text = value.to_s.strip
        text.empty? ? nil : text
      end
    end
  end
end
