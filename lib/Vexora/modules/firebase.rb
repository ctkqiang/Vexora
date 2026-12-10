# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/firebase/scanner"

module Vexora
  module Modules
    # Firebase configuration exposure module.
    class Firebase < Vexora::Modules::PageModule
      describe "firebase",
               "Detect exposed Firebase configuration and flag it for rules verification.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Firebase::Scanner
      end
    end
  end
end
