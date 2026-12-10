# frozen_string_literal: true

require "tmpdir"

require_relative "test_helper"

class AllRunnerTest < Minitest::Test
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
      { target: @values["TARGET"], findings: [{ type: "demo" }] }
    end
  end

  class EmptyModule < FakeModule
    def self.module_name
      "empty"
    end

    def run
      { findings: [] }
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

  class ReportModule < FakeModule
    def self.module_name
      "report"
    end
  end

  class AllModule < FakeModule
    def self.module_name
      "all"
    end
  end

  def with_runner(modules:, **options)
    Dir.mktmpdir do |dir|
      io = StringIO.new
      runner = Vexora::RunAll::Runner.new(
        target: "https://example.com/path?q=1",
        modules: modules,
        output_dir: dir,
        io: io,
        now: Time.utc(2026, 1, 1, 12, 0, 0),
        **options
      )

      yield runner, io
    end
  end

  def test_writes_a_verbose_log_and_summary
    with_runner(modules: [FakeModule, EmptyModule, ExplodingModule]) do |runner, io|
      result = runner.run
      log = File.read(result[:log_path])

      assert_equal "20260101T120000Z_example.com_path_q_1.log", File.basename(result[:log_path])
      assert_includes log, "module: boom (1/3)"
      assert_includes log, '"target": "https://example.com/path?q=1"'
      assert_includes log, "module: fake (3/3)"
      assert_includes log, "kaboom"
      refute_empty log
      assert_equal 3, result[:modules_run]
      assert_equal 1, result[:modules_with_findings]
      assert_equal "ok", result[:modules]["fake"][:status]
      assert_equal "error", result[:modules]["boom"][:status]
      assert_includes result[:mitre].map { |technique| technique[:id] }, "T1592.002"
      assert_includes io.string, "[1/3] boom"
    end
  end

  def test_only_and_skip_filter_the_modules
    with_runner(modules: [FakeModule, EmptyModule], only: "empty") do |runner, _io|
      result = runner.run

      assert_equal ["empty"], result[:modules].keys
    end

    with_runner(modules: [FakeModule, EmptyModule], skip: "empty") do |runner, _io|
      result = runner.run

      assert_equal ["fake"], result[:modules].keys
    end
  end

  def test_progress_uses_ansi_when_color_is_enabled
    with_runner(modules: [FakeModule], color: true) do |runner, io|
      runner.run

      assert_includes io.string, "\e["
    end
  end

  def test_aggregators_are_skipped_by_default
    with_runner(modules: [ReportModule, AllModule, FakeModule]) do |runner, _io|
      result = runner.run

      assert_equal ["fake"], result[:modules].keys
    end
  end

  def test_runs_a_real_module_end_to_end
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      Dir.mktmpdir do |dir|
        runner = Vexora::RunAll::Runner.new(
          target: server.url,
          modules: [Vexora::Modules::SecurityHeaders],
          output_dir: dir,
          io: StringIO.new
        )

        result = runner.run
        log = File.read(result[:log_path])

        assert_equal 1, result[:modules_run]
        assert_equal 1, result[:modules_with_findings]
        assert_includes log, "module: security_headers"
        assert_includes log, '"hsts"'
      end
    end
  end
end
