# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/third_parties/scanner"

module Vexora
  module Modules
    # Third-party dependency mapping module.
    class ThirdParties < Vexora::Modules::PageModule
      describe "third_parties",
               "Map external domains loaded by the page (supply chain / data flow).",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::ThirdParties::Scanner
      end
    end
  end
end
