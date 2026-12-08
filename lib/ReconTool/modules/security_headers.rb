# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/security_headers/scanner"

module ReconTool
  module Modules
    # Security header reconnaissance module.
    class SecurityHeaders < ReconTool::Modules::ResponseModule
      describe "security_headers",
               "Check for missing or weak HTTP security headers.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::SecurityHeaders::Scanner
      end
    end
  end
end
