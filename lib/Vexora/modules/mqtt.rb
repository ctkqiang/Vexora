# frozen_string_literal: true

require "Vexora/modules/mqtt/scanner"

module Vexora
  module Modules
    # MQTT broker exposure audit module.
    class Mqtt < Vexora::Module
      describe "mqtt",
               "Connect to an MQTT broker with an anonymous CONNECT and flag brokers " \
               "that accept unauthenticated clients.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target host or URL of the MQTT broker",
             required: true
      option "PORT",
             description: "MQTT port (1883 plaintext, 8883 with TLS)",
             default: 1883
      option "TLS",
             description: "Wrap the MQTT connection in TLS",
             default: false
      option "TIMEOUT",
             description: "Connection timeout in seconds",
             default: 5

      def run
        Vexora::Mqtt::Scanner.new(
          self["TARGET"],
          port: self["PORT"].to_i,
          timeout: self["TIMEOUT"].to_f,
          tls: self["TLS"] == true || self["TLS"].to_s.match?(/\A(true|yes|1)\z/i)
        ).scan
      end
    end
  end
end
