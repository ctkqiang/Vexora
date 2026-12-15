# frozen_string_literal: true

require "Vexora/modules/ssdp/scanner"

module Vexora
  module Modules
    # UPnP/SSDP device discovery module.
    class Ssdp < Vexora::Module
      describe "ssdp",
               "Discover UPnP/SSDP devices on the local link, read their descriptions, " \
               "and flag Internet Gateway devices.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Host IP or hostname on the local link (SSDP responder)",
             required: true
      option "PORT",
             description: "SSDP UDP port",
             default: 1900
      option "TIMEOUT",
             description: "Response collection window in seconds",
             default: 3

      def run
        Vexora::Ssdp::Scanner.new(
          self["TARGET"],
          port: self["PORT"].to_i,
          timeout: self["TIMEOUT"].to_f
        ).scan
      end
    end
  end
end
