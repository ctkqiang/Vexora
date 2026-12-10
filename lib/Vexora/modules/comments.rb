# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/comments/scanner"

module Vexora
  module Modules
    # Source comment analysis module.
    class Comments < Vexora::Modules::PageModule
      describe "comments",
               "Surface interesting HTML/JavaScript comments (TODOs, internal hosts, secrets hints).",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::Comments::Scanner
      end
    end
  end
end
