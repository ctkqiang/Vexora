# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/verbose_errors/scanner"

module ReconTool
  module Modules
    # Verbose error / debug page detection module.
    class VerboseErrors < ReconTool::Modules::ResponseModule
      describe "verbose_errors",
               "Detect verbose error pages, stack traces and debug output.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::VerboseErrors::Scanner
      end
    end
  end
end
