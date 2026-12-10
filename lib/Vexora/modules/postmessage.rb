# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/postmessage/scanner"

module Vexora
  module Modules
    # postMessage reconnaissance module.
    #
    # Inventories message listeners in the page and its same-origin scripts,
    # flagging listeners that never check the sender origin and postMessage
    # calls that use a wildcard target origin.
    class Postmessage < Vexora::Modules::PageModule
      describe "postmessage",
               "Inventory postMessage calls and message listeners; flag wildcards and missing origin checks.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Postmessage::Scanner
      end
    end
  end
end
