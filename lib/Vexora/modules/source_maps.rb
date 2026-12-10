# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/source_maps/scanner"

module Vexora
  module Modules
    # Source map exposure module.
    class SourceMaps < Vexora::Modules::PageModule
      describe "source_maps",
               "Detect exposed JavaScript source maps referenced by the page or its scripts.",
               author: "哪吒网络安全的钟智强"

      option "MAX_MAPS", description: "Maximum number of source maps to probe", default: 20

      def scanner_class
        Vexora::SourceMaps::Scanner
      end

      def scanner_options
        super.merge(max_maps: self["MAX_MAPS"].to_i)
      end
    end
  end
end
