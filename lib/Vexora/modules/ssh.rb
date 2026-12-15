# frozen_string_literal: true

require "Vexora/modules/ssh/scanner"

module Vexora
  module Modules
    # SSH banner and algorithm audit module.
    class Ssh < Vexora::Module
      describe "ssh",
               "Read an SSH server banner and KEXINIT algorithms, then flag SSHv1 and " \
               "legacy KEX, cipher, MAC and host-key suites.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target host or URL to inspect",
             required: true
      option "PORT",
             description: "Override the SSH port (defaults to 22)",
             default: nil
      option "TIMEOUT",
             description: "Connection timeout in seconds",
             default: 5

      def run
        Vexora::Ssh::Scanner.new(
          self["TARGET"],
          port: blank_to_nil(self["PORT"]),
          timeout: self["TIMEOUT"].to_f
        ).scan
      end

      private

      def blank_to_nil(value)
        value.to_s.strip.empty? ? nil : value.to_i
      end
    end
  end
end
