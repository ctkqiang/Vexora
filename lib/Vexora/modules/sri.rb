# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/sri/scanner"

module Vexora
  module Modules
    # Subresource Integrity reconnaissance module.
    class Sri < Vexora::Modules::ResponseModule
      describe "sri",
               "Find cross-origin scripts and stylesheets loaded without Subresource Integrity.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Sri::Scanner
      end
    end
  end
end
