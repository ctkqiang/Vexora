# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/cookies/scanner"

module Vexora
  module Modules
    # Cookie security reconnaissance module.
    class Cookies < Vexora::Modules::ResponseModule
      describe "cookies",
               "Inspect Set-Cookie attributes for missing Secure/HttpOnly/SameSite flags.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Cookies::Scanner
      end
    end
  end
end
