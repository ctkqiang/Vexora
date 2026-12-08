# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/waf_cdn/scanner"

module ReconTool
  module Modules
    # WAF / CDN detection module.
    class WafCdn < ReconTool::Modules::ResponseModule
      describe "waf_cdn",
               "Detect WAF, CDN and caching layers from headers, cookies and server banners.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::WafCdn::Scanner
      end
    end
  end
end
