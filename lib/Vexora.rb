# frozen_string_literal: true

require "Vexora/version"

module Vexora
  class Error < StandardError; end
end

require "Vexora/mitre"
require "Vexora/http"
require "Vexora/probe"
require "Vexora/dns_query"
require "Vexora/page_scanner"
require "Vexora/command"
require "Vexora/framework/module"
require "Vexora/framework/registry"
require "Vexora/framework/page_module"
require "Vexora/framework/console"

Vexora::Registry.load_all
