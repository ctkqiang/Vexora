# frozen_string_literal: true

require "Vexora/modules/bluetooth/scanner"

module Vexora
  module Modules
    # Local Bluetooth adapter and device inventory module.
    class Bluetooth < Vexora::Module
      describe "bluetooth",
               "Inventory the local Bluetooth adapter and known/paired devices, " \
               "and flag discoverable or open pairing states.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Local Bluetooth adapter or scope label (e.g. hci0, default)",
             required: true
      option "TIMEOUT",
             description: "Command timeout in seconds",
             default: 15

      def run
        Vexora::Bluetooth::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
