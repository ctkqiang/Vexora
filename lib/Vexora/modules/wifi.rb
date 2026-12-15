# frozen_string_literal: true

require "Vexora/modules/wifi/scanner"

module Vexora
  module Modules
    # Local Wi-Fi discovery and security-posture module.
    class Wifi < Vexora::Module
      describe "wifi",
               "Inventory nearby Wi-Fi networks via the local adapter and flag open, WEP, " \
               "legacy WPA, WPS and duplicate SSIDs.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Local wireless interface or scope label (e.g. en0, wlan0, local)",
             required: true
      option "TIMEOUT",
             description: "Command timeout in seconds",
             default: 15

      def run
        Vexora::Wifi::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
