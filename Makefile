# ReconTool — developer Makefile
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
GEM     := ReconTool
VERSION := $(shell ruby -Ilib -e 'require "ReconTool/version"; print ReconTool::VERSION' 2>/dev/null)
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

.PHONY: help setup console run list check test format lint build clean version

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## Install development dependencies (bundle install)
	bundle install

console: ## Open an interactive IRB console with the library loaded
	@ruby -Ilib -e 'require "ReconTool"; require "irb"; IRB.start'

run: ## Launch the ReconTool console; pass commands via ARGS="..."
	@ruby -Ilib exe/recontool $(ARGS)

list: ## List the available tool modules
	@ruby -Ilib exe/recontool -x "show modules"

check: ## Syntax-check every Ruby source file
	@find lib -name '*.rb' -print0 | xargs -0 -n1 ruby -c
	@ruby -c exe/recontool

test: check ## Run syntax checks and a load smoke test
	@ruby -Ilib -e 'require "ReconTool"; puts "Loaded #{ReconTool::Registry.modules.size} module(s): #{ReconTool::Registry.modules.map(&:module_name).join(", ")}"'

format: ## Auto-correct style with RuboCop
	$(call run_rubocop,-A)

lint: ## Check style with RuboCop without modifying files
	$(call run_rubocop,)

build: ## Build the gem package into pkg/
	@gem build $(GEM).gemspec

clean: ## Remove build artifacts
	@rm -f $(GEM)-*.gem

version: ## Print the current gem version
	@echo $(VERSION)
