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

      option "REDACT",
             description: "Mask sensitive claims and the signature in output (true/false)",
             default: false

      def scanner_class
        Vexora::Jwt::Scanner
      end

      def scanner_options
        super.merge(redact: truthy?(self["REDACT"]))
      end
    end
  end
end
