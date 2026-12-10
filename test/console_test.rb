# frozen_string_literal: true

require_relative "test_helper"

class ConsoleTest < Minitest::Test
  def setup
    @output = StringIO.new
  end

  def console
    Vexora::Console.new(input: StringIO.new(""), output: @output)
  end

  def run_script(script)
    console.run_script(script)
    @output.string
  end

  def test_show_modules_lists_the_bundled_modules
    output = run_script("show modules")

    assert_includes output, "datadog"
    assert_includes output, "secrets"
  end

  def test_use_unknown_module
    assert_includes run_script("use nope"), "Unknown module"
  end

  def test_use_and_show_options
    output = run_script("use secrets; show options")

    assert_includes output, "Module options (secrets)"
    assert_includes output, "TARGET"
    refute_includes output, "RED_TEAM_NOTE"
  end

  def test_set_prints_the_assignment
    assert_includes run_script("use secrets; set TARGET https://example.com"),
                    "TARGET => https://example.com"
  end

  def test_set_without_a_selected_module
    assert_includes run_script("set TARGET x"), "No module selected"
  end

  def test_run_without_required_options_reports_the_error
    output = run_script("use secrets; run")

    assert_includes output, "Missing required option"
    assert_includes output, "TARGET"
  end

  def test_unknown_command
    assert_includes run_script("frobnicate"), "Unknown command"
  end

  def test_help_lists_commands
    output = run_script("help")

    assert_includes output, "show modules"
    assert_includes output, "use <module>"
  end

  def test_back_at_top_level
    assert_includes run_script("back"), "Already at top level"
  end

  def test_exit_stops_the_script
    output = run_script("exit; show modules")

    refute_includes output, "Modules"
  end

  def test_run_against_a_local_target
    FakeServer.serve("/" => { body: "<html>AKIAIOSFODNN7EXAMPLE</html>" }) do |server|
      output = run_script(
        "use secrets; set TARGET #{server.url}; run"
      )

      assert_includes output, "\"secrets_found\": true"
      assert_includes output, "aws_access_key_id"
      assert_includes output, "\"mitre\""
      assert_includes output, "T1552.001"
    end
  end

  def test_output_is_plain_when_not_a_tty
    refute_includes run_script("show modules"), "\e["
  end

  def test_start_renders_the_banner_and_prompt
    output = StringIO.new
    console = Vexora::Console.new(input: StringIO.new("exit\n"), output: output, color: false)

    console.start

    assert_includes output.string, "V E X O R A"
    assert_includes output.string, "vexora ❯"
  end

  def test_start_uses_ansi_when_color_is_enabled
    output = StringIO.new
    console = Vexora::Console.new(input: StringIO.new("exit\n"), output: output, color: true)

    console.start

    assert_includes output.string, "\e["
  end

  def test_run_highlights_json_when_color_is_enabled
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      output = StringIO.new
      console = Vexora::Console.new(input: StringIO.new(""), output: output, color: true)
      console.run_script("use security_headers; set TARGET #{server.url}; run")

      assert_includes output.string, "\e["
      assert_includes output.string, "hsts"
    end
  end
end
