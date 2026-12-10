# frozen_string_literal: true

require_relative "test_helper"

class ThemeTest < Minitest::Test
  def test_a_disabled_theme_returns_plain_text
    theme = Vexora::Theme.new(false)

    assert_equal "hello", theme.bold("hello")
    assert_equal "hello", theme.bold_cyan("hello")
    refute theme.enabled?
  end

  def test_an_enabled_theme_wraps_text_in_ansi_codes
    theme = Vexora::Theme.new(true)

    assert_equal "\e[1mhello\e[0m", theme.bold("hello")
    assert_includes theme.cyan("hello"), "\e[36m"
    assert theme.enabled?
  end
end
