# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/endpoints/scanner"

module Vexora
  module Modules
    # Endpoint discovery module.
    class Endpoints < Vexora::Modules::PageModule
      describe "endpoints",
               "Harvest API endpoints and internal paths from the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Endpoints::Scanner
      end
    end
  end
end
