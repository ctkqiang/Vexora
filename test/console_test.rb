# frozen_string_literal: true

require_relative "test_helper"

class ConsoleTest < Minitest::Test
  def setup
    @output = StringIO.new
  end

  def console
    ReconTool::Console.new(input: StringIO.new(""), output: @output)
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
    assert_includes output, "RED_TEAM_NOTE"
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
        "use secrets; set TARGET #{server.url}; set RED_TEAM_NOTE qa; run"
      )

      assert_includes output, "\"secrets_found\": true"
      assert_includes output, "aws_access_key_id"
    end
  end
end
