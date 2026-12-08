# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/pii/scanner"

module ReconTool
  module Modules
    # PII harvesting module.
    class Pii < ReconTool::Modules::PageModule
      describe "pii",
               "Harvest email addresses and phone numbers exposed in the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Pii::Scanner
      end
    end
  end
end
