# frozen_string_literal: true

require "rubygems"
require "rubygems/specification"
require_relative "test_helper"

class GemspecTest < Minitest::Test
  GEMSPEC_PATH = File.expand_path("../Vexora.gemspec", __dir__)

  def setup
    @spec = Gem::Specification.load(GEMSPEC_PATH)
  end

  def test_gemspec_is_valid_and_has_no_placeholders
    refute_nil @spec
    assert_equal "Vexora", @spec.name
    assert_equal Vexora::VERSION, @spec.version.to_s
    assert_equal "MIT", @spec.license
    assert_equal "https://github.com/ctkqiang/Vexora", @spec.homepage

    [@spec.summary, @spec.description, @spec.homepage, *@spec.metadata.values].each do |value|
      refute_match(/TODO/i, value.to_s)
    end

    assert_equal "https://rubygems.org", @spec.metadata["allowed_push_host"]
    @spec.validate(false)
  end

  def test_gemspec_exposes_executables_and_runtime_files
    assert_equal "exe", @spec.bindir
    assert_equal %w[vexora vexora-mcp], @spec.executables.sort
    assert_includes @spec.files, "lib/Vexora.rb"
    assert_includes @spec.files, "lib/Vexora/mcp.rb"
    assert_includes @spec.files, "exe/vexora"
    assert_includes @spec.files, "exe/vexora-mcp"
    assert_includes @spec.files, "README.md"
    assert_includes @spec.files, "LICENSE.txt"
    assert_includes @spec.files, "CHANGELOG.md"

    refute(@spec.files.any? { |f| f.start_with?("test/", "bin/", "out/", "pkg/") })
    refute(@spec.files.any? { |f| f.include?(".DS_Store") })
  end
end
