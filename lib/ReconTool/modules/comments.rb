# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/comments/scanner"

module ReconTool
  module Modules
    # Source comment analysis module.
    class Comments < ReconTool::Modules::PageModule
      describe "comments",
               "Surface interesting HTML/JavaScript comments (TODOs, internal hosts, secrets hints).",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Comments::Scanner
      end
    end
  end
end
