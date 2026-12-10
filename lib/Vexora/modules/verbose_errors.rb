# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/verbose_errors/scanner"

module Vexora
  module Modules
    # Verbose error / debug page detection module.
    class VerboseErrors < Vexora::Modules::ResponseModule
      describe "verbose_errors",
               "Detect verbose error pages, stack traces and debug output.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::VerboseErrors::Scanner
      end
    end
  end
end
