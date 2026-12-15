# frozen_string_literal: true

require "Vexora/modules/spring_actuator/scanner"

module Vexora
  module Modules
    # Spring Boot Actuator exposure module.
    class SpringActuator < Vexora::Module
      describe "spring_actuator",
               "Probe Spring Boot Actuator endpoints (including legacy paths) for exposed " \
               "env, heapdump, jolokia, configprops, gateway routes and other sensitive surfaces.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::SpringActuator::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
