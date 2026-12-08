# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/sri/scanner"

module ReconTool
  module Modules
    # Subresource Integrity reconnaissance module.
    class Sri < ReconTool::Modules::ResponseModule
      describe "sri",
               "Find cross-origin scripts and stylesheets loaded without Subresource Integrity.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Sri::Scanner
      end
    end
  end
end
