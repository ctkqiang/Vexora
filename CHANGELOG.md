# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

### Added

- Modular Metasploit-style reconnaissance console (`vexora`) with 68 passive, active, network, external enrichment, platform, and aggregator modules.
- Built-in MITRE ATT&CK technique mappings across all modules and findings.
- Stdio Model Context Protocol server (`vexora-mcp`) exposing all modules as MCP tools, plus resources and client configurations.
- RubyGem packaging supporting `gem install Vexora` with both `vexora` and `vexora-mcp` executables.
