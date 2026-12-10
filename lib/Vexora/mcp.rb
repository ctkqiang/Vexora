# frozen_string_literal: true

require "Vexora"
require "Vexora/mcp/server"
require "Vexora/mcp/tool_registry"

module Vexora
  # Model Context Protocol (MCP) server for Vexora.
  #
  # The stdio server exposes every registered recon module as an MCP tool,
  # plus discovery, module-info, generic-run and console tools.
  module MCP
    VERSION = Vexora::VERSION
  end
end
