# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/security_headers/scanner"

module Vexora
  module Modules
    # Security header reconnaissance module.
    class SecurityHeaders < Vexora::Modules::ResponseModule
      describe "security_headers",
               "Check for missing or weak HTTP security headers.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::SecurityHeaders::Scanner
      end
    end
  end
end
