# frozen_string_literal: true

require "Vexora/modules/mdns/scanner"

module Vexora
  module Modules
    # mDNS / DNS-SD service discovery module.
    class Mdns < Vexora::Module
      describe "mdns",
               "Discover mDNS/DNS-SD service types and instances advertised by a host on the local link.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Host IP or hostname on the local link to query over mDNS",
             required: true
      option "PORT",
             description: "mDNS UDP port",
             default: 5353
      option "TIMEOUT",
             description: "Response collection window in seconds",
             default: 3

      def run
        Vexora::Mdns::Scanner.new(
          self["TARGET"],
          port: self["PORT"].to_i,
          timeout: self["TIMEOUT"].to_f
        ).scan
      end
    end
  end
end
