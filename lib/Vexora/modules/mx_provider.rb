# frozen_string_literal: true

require "Vexora/modules/mx_provider/scanner"

module Vexora
  module Modules
    # Mail provider attribution module.
    class MxProvider < Vexora::Module
      describe "mx_provider",
               "Resolve MX records and attribute the domain to a mail provider.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Domain to query", required: true
      def run
        result = Vexora::MxProvider::Scanner.new(Vexora::HTTP.host(self["TARGET"])).scan
        result
      end
    end
  end
end
