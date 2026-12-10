# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/csp/scanner"

module Vexora
  module Modules
    # Content-Security-Policy analysis module.
    class Csp < Vexora::Modules::ResponseModule
      describe "csp",
               "Parse the Content-Security-Policy and flag unsafe directives and gaps.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Csp::Scanner
      end
    end
  end
end
