# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/third_parties/scanner"

module ReconTool
  module Modules
    # Third-party dependency mapping module.
    class ThirdParties < ReconTool::Modules::PageModule
      describe "third_parties",
               "Map external domains loaded by the page (supply chain / data flow).",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::ThirdParties::Scanner
      end
    end
  end
end
