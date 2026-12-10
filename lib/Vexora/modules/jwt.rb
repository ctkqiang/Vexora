# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/jwt/scanner"

module Vexora
  module Modules
    # JSON Web Token analysis module.
    class Jwt < Vexora::Modules::PageModule
      describe "jwt",
               "Find JWTs in the page and its scripts, then decode the header and claims.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Jwt::Scanner
      end
    end
  end
end
