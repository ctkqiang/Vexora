# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/tech_fingerprint/scanner"

module Vexora
  module Modules
    # Technology fingerprinting module.
    class TechFingerprint < Vexora::Modules::ResponseModule
      describe "tech_fingerprint",
               "Fingerprint the web server, framework, CMS and client libraries.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::TechFingerprint::Scanner
      end
    end
  end
end
