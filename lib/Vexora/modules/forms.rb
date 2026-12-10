# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/forms/scanner"

module Vexora
  module Modules
    # Form inventory module.
    class Forms < Vexora::Modules::PageModule
      describe "forms",
               "Inventory HTML forms and flag missing CSRF tokens and insecure actions.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Forms::Scanner
      end
    end
  end
end
