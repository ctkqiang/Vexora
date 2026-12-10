# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/cache_headers/scanner"

module Vexora
  module Modules
    # Cache header analysis module.
    class CacheHeaders < Vexora::Modules::ResponseModule
      describe "cache_headers",
               "Analyse Cache-Control / Vary / Age headers for cache poisoning and leakage risk.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::CacheHeaders::Scanner
      end
    end
  end
end
