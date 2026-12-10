# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/websocket_endpoints/scanner"

module Vexora
  module Modules
    # WebSocket endpoint discovery module.
    class WebsocketEndpoints < Vexora::Modules::PageModule
      describe "websocket_endpoints",
               "Extract WebSocket (ws://, wss://) endpoints from the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::WebsocketEndpoints::Scanner
      end
    end
  end
end
