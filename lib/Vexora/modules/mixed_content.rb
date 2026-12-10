# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/mixed_content/scanner"

module Vexora
  module Modules
    # Mixed content detection module.
    class MixedContent < Vexora::Modules::PageModule
      describe "mixed_content",
               "Flag insecure http:// resources loaded from an https:// page.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::MixedContent::Scanner
      end
    end
  end
end
