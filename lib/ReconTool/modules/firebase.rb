# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/firebase/scanner"

module ReconTool
  module Modules
    # Firebase configuration exposure module.
    class Firebase < ReconTool::Modules::PageModule
      describe "firebase",
               "Detect exposed Firebase configuration and flag it for rules verification.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Firebase::Scanner
      end
    end
  end
end
