# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/tech_fingerprint/scanner"

module ReconTool
  module Modules
    # Technology fingerprinting module.
    class TechFingerprint < ReconTool::Modules::ResponseModule
      describe "tech_fingerprint",
               "Fingerprint the web server, framework, CMS and client libraries.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::TechFingerprint::Scanner
      end
    end
  end
end
