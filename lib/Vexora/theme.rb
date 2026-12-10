# frozen_string_literal: true

module Vexora
  # Small ANSI theme for the console. Colours are opt-in and are only enabled
  # for a TTY output (or explicitly), so piped and test output stays plain.
  class Theme
    CODES = {
      reset: "\e[0m",
      bold: "\e[1m",
      dim: "\e[2m",
      red: "\e[31m",
      green: "\e[32m",
      yellow: "\e[33m",
      blue: "\e[34m",
      magenta: "\e[35m",
      cyan: "\e[36m",
      gray: "\e[90m",
      bright_cyan: "\e[96m",
      bright_white: "\e[97m"
    }.freeze

    def initialize(enabled)
      @enabled = enabled
    end

    def enabled?
      @enabled
    end

    def style(text, *names)
      return text.to_s unless @enabled

      codes = names.map { |name| CODES[name] }.compact.join
      return text.to_s if codes.empty?

      "#{codes}#{text}#{CODES[:reset]}"
    end

    def bold(text)
      style(text, :bold)
    end

    def dim(text)
      style(text, :dim)
    end

    def red(text)
      style(text, :red)
    end

    def green(text)
      style(text, :green)
    end

    def yellow(text)
      style(text, :yellow)
    end

    def magenta(text)
      style(text, :magenta)
    end

    def cyan(text)
      style(text, :cyan)
    end

    def gray(text)
      style(text, :gray)
    end

    def bold_cyan(text)
      style(text, :bold, :bright_cyan)
    end

    def bold_white(text)
      style(text, :bold, :bright_white)
    end
  end
end
