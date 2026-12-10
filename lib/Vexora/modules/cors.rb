# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/cors/scanner"

module Vexora
  module Modules
    # CORS misconfiguration detection module.
    class Cors < Vexora::Modules::ResponseModule
      describe "cors",
               "Inspect CORS headers for wildcard, null and reflected-origin misconfigurations.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Cors::Scanner
      end
    end
  end
end
