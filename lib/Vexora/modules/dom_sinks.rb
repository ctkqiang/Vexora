# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/dom_sinks/scanner"

module Vexora
  module Modules
    # DOM sink mapping module.
    class DomSinks < Vexora::Modules::PageModule
      describe "dom_sinks",
               "Map dangerous JavaScript sinks (innerHTML, eval, document.write) as a DOM-XSS surface.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::DomSinks::Scanner
      end
    end
  end
end
