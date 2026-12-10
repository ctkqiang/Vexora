# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/pii/scanner"

module Vexora
  module Modules
    # PII harvesting module.
    class Pii < Vexora::Modules::PageModule
      describe "pii",
               "Harvest email addresses and phone numbers exposed in the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Pii::Scanner
      end
    end
  end
end
