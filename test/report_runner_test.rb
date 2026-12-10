# frozen_string_literal: true

require_relative "test_helper"

class ReportRunnerTest < Minitest::Test
  class FakeModule
    def self.module_name
      "fake"
    end

    def self.option_definitions
      { "TARGET" => {} }
    end

    def initialize
      @values = {}
    end

    def set(name, value)
      @values[name] = value
    end

    def run
      { target: @values["TARGET"], findings: [] }
    end
  end

  class ExplodingModule < FakeModule
    def self.module_name
      "boom"
    end

    def run
      raise "kaboom"
    end
  end

  def runner(**options)
    Vexora::Report::Runner.new(target: "https://example.com", **options)
  end

  def with_modules(modules)
    registry = Vexora::Registry
    original = registry.instance_variable_get(:@modules)
    registry.instance_variable_set(:@modules, modules)
    yield
  ensure
    registry.instance_variable_set(:@modules, original)
  end

  def test_include_logic_honours_skip_only_and_self
    subject = runner

    assert subject.send(:include?, "secrets")
    refute subject.send(:include?, "report")
    refute subject.send(:include?, "all")

    assert runner(skip: "secrets").send(:include?, "secrets") == false
    assert runner(only: "secrets").send(:include?, "secrets")
    refute runner(only: "secrets").send(:include?, "cookies")
  end

  def test_findings_predicate
    subject = runner

    assert subject.send(:findings?, findings: [1])
    refute subject.send(:findings?, findings: [])
    refute subject.send(:findings?, "not a hash")
  end

  def test_run_aggregates_results
    with_modules([FakeModule]) do
      result = runner.run

      assert_equal 1, result[:modules_run]
      assert_equal 0, result[:modules_with_findings]
      assert_equal "https://example.com", result[:results]["fake"][:target]
      refute_empty result[:mitre]
      assert_includes result[:mitre].map { |technique| technique[:id] }, "T1592.002"
    end
  end

  def test_run_captures_module_errors
    with_modules([ExplodingModule]) do
      result = runner.run

      assert_equal "kaboom", result[:results]["boom"][:error]
    end
  end
end
