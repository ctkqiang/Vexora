# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/waf_cdn/scanner"

module Vexora
  module Modules
    # WAF / CDN detection module.
    class WafCdn < Vexora::Modules::ResponseModule
      describe "waf_cdn",
               "Detect WAF, CDN and caching layers from headers, cookies and server banners.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::WafCdn::Scanner
      end
    end
  end
end
