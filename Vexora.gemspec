# frozen_string_literal: true

lib = File.expand_path("lib", __dir__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require "Vexora/version"

Gem::Specification.new do |spec|
  spec.name          = "Vexora"
  spec.version       = Vexora::VERSION
  spec.authors       = ["哪吒网络安全的钟智强"]
  spec.email         = ["johnmelodymel@qq.com"]

  spec.summary       = "Modular reconnaissance console and MCP server for authorized security testing"
  spec.description   = "Vexora is a modular reconnaissance console and Model Context Protocol (MCP) " \
                       "server for authorized security testing. It bundles 84 passive, active, local radio, " \
                       "network, service, panel and platform-specific modules with MITRE ATT&CK mappings behind a " \
                       "Metasploit-style CLI and stdio MCP server."
  spec.homepage      = "https://github.com/ctkqiang/Vexora"
  spec.license       = "MIT"

  spec.required_ruby_version = ">= 2.6.0"

  spec.metadata["allowed_push_host"] = "https://rubygems.org"
  spec.metadata["source_code_uri"]   = "https://github.com/ctkqiang/Vexora"
  spec.metadata["changelog_uri"]     = "https://github.com/ctkqiang/Vexora/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"]   = "https://github.com/ctkqiang/Vexora/issues"
  spec.metadata["documentation_uri"] = "https://github.com/ctkqiang/Vexora#readme"

  spec.files = Dir.chdir(__dir__) do
    (
      Dir.glob("{lib,exe}/**/*") +
      %w[README.md LICENSE.txt CODE_OF_CONDUCT.md CHANGELOG.md]
    ).select { |f| File.file?(f) && !f.split("/").any? { |segment| segment.start_with?(".") } }
      .uniq
      .sort
  end
  spec.bindir        = "exe"
  spec.executables   = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]
end
