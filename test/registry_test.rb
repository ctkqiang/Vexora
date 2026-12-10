# frozen_string_literal: true

require_relative "test_helper"

class RegistryTest < Minitest::Test
  def test_loads_the_bundled_modules
    names = ReconTool::Registry.modules.map(&:module_name)

    assert_includes names, "datadog"
    assert_includes names, "secrets"
  end

  def test_find_is_case_insensitive
    assert_equal "datadog", ReconTool::Registry.find("DATADOG").module_name
    assert_equal "secrets", ReconTool::Registry.find("secrets").module_name
  end

  def test_find_unknown_module_returns_nil
    assert_nil ReconTool::Registry.find("does-not-exist")
  end

  def test_register_is_idempotent
    klass = ReconTool::Registry.modules.first
    before = ReconTool::Registry.modules.size

    ReconTool::Registry.register(klass)

    assert_equal before, ReconTool::Registry.modules.size
  end
end
