# Vexora — developer Makefile
#
# Common tasks for the gem. Run `make` (or `make help`) to list the targets.
# The gem has no runtime dependencies, so most targets run with plain Ruby and
# do not need Bundler. `make setup` / `make test` use Bundler when available.
#
# Examples:
#   make run                      # interactive console
#   make run ARGS='-x "show modules; use secrets; show options"'
#   make check

SHELL   := /bin/bash
GEM     := Vexora
VERSION := $(shell ruby -Ilib -e 'require "Vexora/version"; print Vexora::VERSION' 2>/dev/null)
# Prefer rubocop on PATH; fall back to rbenv, whose gemset may hold it even
# when the shell's active Ruby (e.g. system Ruby) does not.
RUBOCOP := $(shell command -v rubocop 2>/dev/null || (command -v rbenv >/dev/null 2>&1 && rbenv which rubocop 2>/dev/null))

# Run RuboCop with the given flags, or fail with an install hint.
define run_rubocop
@if [ -z "$(RUBOCOP)" ]; then \
	echo "RuboCop is not installed — run 'gem install rubocop' or add it to the Gemfile."; \
	exit 1; \
fi
@$(RUBOCOP) $(1)
endef

.DEFAULT_GOAL := help

.PHONY: help setup console run list check test format lint build binaries install clean version mcp mcp-test

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## Install development dependencies (bundle install)
	bundle install

console: ## Open an interactive IRB console with the library loaded
	@ruby -Ilib -e 'require "Vexora"; require "irb"; IRB.start'

run: ## Launch the Vexora console; pass commands via ARGS="..."
	@ruby -Ilib exe/vexora $(ARGS)

list: ## List the available tool modules
	@ruby -Ilib exe/vexora -x "show modules"

mcp: ## Launch the Vexora MCP server (stdio; silent by design — use mcp-test to verify)
	@ruby -Ilib exe/vexora-mcp

mcp-test: ## Smoke-test the MCP server (initialize + tools/list) over stdio
	@printf '%s\n' \
	  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"make-mcp-test","version":"1.0"}}}' \
	  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
	| ruby -Ilib exe/vexora-mcp | ruby -rjson -e ' \
	  seen_init = seen_tools = 0; \
	  ARGF.each_line do |line| \
	    msg = JSON.parse(line) rescue next; \
	    seen_init  += 1 if msg["id"] == 1 && msg.dig("result", "serverInfo", "name") == "vexora"; \
	    seen_tools += msg["result"]["tools"].size if msg["id"] == 2 && msg.dig("result", "tools").is_a?(Array); \
	  end; \
	  abort "initialize handshake failed" if seen_init.zero?; \
	  abort "tools/list failed" if seen_tools.zero?; \
	  puts "MCP server OK: handshake succeeded, #{seen_tools} tools listed" \
	'

check: ## Syntax-check every Ruby source file
	@find lib -name '*.rb' -print0 | xargs -0 -n1 ruby -c >/dev/null
	@ruby -c exe/vexora >/dev/null
	@ruby -c exe/vexora-mcp >/dev/null
	@echo "Syntax OK"

test: check ## Run the Minitest suite (verbose)
	@ruby -Ilib -Itest -e 'Dir["test/**/*_test.rb"].sort.each { |file| require File.expand_path(file) }' -- -v

format: ## Auto-correct style with RuboCop
	$(call run_rubocop,-A)

lint: ## Check style with RuboCop without modifying files
	$(call run_rubocop,)

build: ## Build the .gem package into pkg/
	@mkdir -p pkg
	@gem build $(GEM).gemspec -o pkg/$(GEM)-$(VERSION).gem

binaries: ## Build universal (Linux/macOS/Windows) .com binaries with OCRAN + CosmoRuby
	@bash script/build-binaries.sh dist

install: build ## Build and install the gem locally
	@gem install --local pkg/$(GEM)-$(VERSION).gem

clean: ## Remove build artifacts
	@rm -rf pkg $(GEM)-*.gem

version: ## Print the current gem version
	@echo $(VERSION)
