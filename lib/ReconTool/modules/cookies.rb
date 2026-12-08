# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/cookies/scanner"

module ReconTool
  module Modules
    # Cookie security reconnaissance module.
    class Cookies < ReconTool::Modules::ResponseModule
      describe "cookies",
               "Inspect Set-Cookie attributes for missing Secure/HttpOnly/SameSite flags.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::Cookies::Scanner
      end
    end
  end
end
