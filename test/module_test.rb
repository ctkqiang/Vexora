# frozen_string_literal: true

require_relative "test_helper"

# Sample module used to exercise the ReconTool::Module base class. It is
# removed from the global registry so it does not leak into other tests.
class SampleModule < ReconTool::Module
  describe "sample", "Sample module used by the tests", author: "QA"

  option "TARGET", description: "Target", required: true
  option "RETRIES", description: "Retries", default: 3

  def run
    { target: self["TARGET"], retries: self["RETRIES"] }
  end
end

ReconTool::Registry.modules.delete(SampleModule)

class ModuleTest < Minitest::Test
  def setup
    @mod = SampleModule.new
  end

  def test_metadata
    assert_equal "sample", SampleModule.module_name
    assert_equal "Sample module used by the tests", SampleModule.description
    assert_equal "QA", SampleModule.author
  end

  def test_defaults_are_applied_on_initialization
    assert_equal 3, @mod["RETRIES"]
    assert_nil @mod["TARGET"]
  end

  def test_set_and_get_are_case_insensitive
    @mod.set("target", "https://example.com")

    assert_equal "https://example.com", @mod["TARGET"]
    assert_equal "https://example.com", @mod["target"]
  end

  def test_set_unknown_option_raises
    error = assert_raises(ReconTool::Error) { @mod.set("NOPE", "x") }

    assert_match(/Unknown option/, error.message)
  end

  def test_unset_clears_the_value
    @mod.set("TARGET", "x")
    @mod.unset("TARGET")

    assert_nil @mod["TARGET"]
  end

  def test_missing_required_options
    assert_equal ["TARGET"], @mod.missing_required_options

    @mod.set("TARGET", "x")

    assert_empty @mod.missing_required_options
  end

  def test_blank_required_option_counts_as_missing
    @mod.set("TARGET", "")

    assert_equal ["TARGET"], @mod.missing_required_options
  end

  def test_validate_raises_when_required_missing
    error = assert_raises(ReconTool::Error) { @mod.validate! }

    assert_match(/TARGET/, error.message)
  end

  def test_validate_passes_when_required_set
    @mod.set("TARGET", "x")

    assert_nil @mod.validate!
  end

  def test_options_table
    @mod.set("TARGET", "x")
    options = @mod.options

    assert_equal "TARGET", options.first[:name]
    assert_equal "x", options.first[:value]
    assert options.first[:required]
    refute options.last[:required]
    assert_equal 3, options.last[:default]
  end

  def test_run_returns_a_hash
    @mod.set("TARGET", "https://example.com")

    assert_equal({ target: "https://example.com", retries: 3 }, @mod.run)
  end

  def test_base_module_run_is_not_implemented
    assert_raises(NotImplementedError) { ReconTool::Module.new.run }
  end
end
