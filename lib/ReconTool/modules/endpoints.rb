# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/endpoints/scanner"

module ReconTool
  module Modules
    # Endpoint discovery module.
    class Endpoints < ReconTool::Modules::PageModule
      describe "endpoints",
               "Harvest API endpoints and internal paths from the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Endpoints::Scanner
      end
    end
  end
end
