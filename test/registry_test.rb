# frozen_string_literal: true

require_relative "test_helper"

class RegistryTest < Minitest::Test
  def test_loads_the_bundled_modules
    names = Vexora::Registry.modules.map(&:module_name)

    assert_includes names, "datadog"
    assert_includes names, "secrets"
  end

  def test_find_is_case_insensitive
    assert_equal "datadog", Vexora::Registry.find("DATADOG").module_name
    assert_equal "secrets", Vexora::Registry.find("secrets").module_name
  end

  def test_find_unknown_module_returns_nil
    assert_nil Vexora::Registry.find("does-not-exist")
  end

  def test_register_is_idempotent
    klass = Vexora::Registry.modules.first
    before = Vexora::Registry.modules.size

    Vexora::Registry.register(klass)

    assert_equal before, Vexora::Registry.modules.size
  end
end
