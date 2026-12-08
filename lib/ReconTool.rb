# frozen_string_literal: true

require "ReconTool/version"

module ReconTool
  class Error < StandardError; end
end

require "ReconTool/mitre"
require "ReconTool/http"
require "ReconTool/page_scanner"
require "ReconTool/framework/module"
require "ReconTool/framework/registry"
require "ReconTool/framework/page_module"
require "ReconTool/framework/console"

ReconTool::Registry.load_all
