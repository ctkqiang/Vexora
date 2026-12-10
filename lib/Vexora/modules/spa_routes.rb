# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/spa_routes/scanner"

module Vexora
  module Modules
    # Single-page-application route discovery module.
    class SpaRoutes < Vexora::Modules::PageModule
      describe "spa_routes",
               "Extract client-side routes (React Router, Vue Router, Angular) from scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::SpaRoutes::Scanner
      end
    end
  end
end
