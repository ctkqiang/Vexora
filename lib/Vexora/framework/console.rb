# frozen_string_literal: true

require "json"

require "Vexora/theme"
require "Vexora/version"

module Vexora
  # Metasploit-style console with a small modern ANSI theme:
  #
  #   vexora ❯ show modules
  #   vexora ❯ use secrets
  #   vexora (secrets) ❯ set TARGET https://example.com
  #   vexora (secrets) ❯ run
  class Console
    BANNER_WIDTH = 54
    JSON_TOKEN = /("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)/.freeze

    def initialize(input: $stdin, output: $stdout, color: nil)
      @input = input
      @output = output
      @current = nil
      @theme = Theme.new(color.nil? ? color_enabled? : color)
    end

    def start
      @output.puts
      @output.puts banner
      @output.puts
      loop do
        @output.print prompt
        line = @input.gets
        break if line.nil?

        line = line.strip
        next if line.empty?

        break if execute(line) == :exit
      end
      @output.puts
    end

    # Runs a sequence of commands separated by ';' (used by `vexora -x`).
    def run_script(script)
      script.split(";").map(&:strip).reject(&:empty?).each do |line|
        break if execute(line) == :exit
      end
    end

    def execute(line)
      command = line.split(/\s+/, 2).first

      case command.downcase
      when "use" then cmd_use(line)
      when "set" then cmd_set(line)
      when "unset" then cmd_unset(line)
      when "show" then cmd_show(line)
      when "run", "exploit" then cmd_run
      when "back" then cmd_back
      when "help", "?" then cmd_help
      when "exit", "quit" then :exit
      else
        @output.puts "#{@theme.red("✖")} Unknown command: #{command}. Type 'help' for a list of commands."
      end
    end

    private

    def banner
      border = "─" * BANNER_WIDTH
      name = "V E X O R A".ljust(BANNER_WIDTH - 2)
      subtitle = "reconnaissance console  ·  v#{Vexora::VERSION}".ljust(BANNER_WIDTH - 2)

      [
        @theme.gray("╭#{border}╮"),
        "#{@theme.gray("│")} #{@theme.bold_cyan(name)} #{@theme.gray("│")}",
        "#{@theme.gray("│")} #{@theme.dim(subtitle)} #{@theme.gray("│")}",
        @theme.gray("╰#{border}╯")
      ].join("\n")
    end

    def prompt
      if @current
        "#{@theme.bold_cyan("vexora")} #{@theme.gray("(")}#{@theme.yellow(@current.name)}" \
          "#{@theme.gray(")")} #{@theme.magenta("❯")} "
      else
        "#{@theme.bold_cyan("vexora")} #{@theme.magenta("❯")} "
      end
    end

    def cmd_use(line)
      name = line.split(/\s+/, 2)[1].to_s.strip
      return @output.puts "Usage: use <module>" if name.empty?

      klass = Registry.find(name)
      return @output.puts "#{@theme.red("✖")} Unknown module: #{name}. Type 'show modules'." unless klass

      @current = klass.new
      @output.puts "#{@theme.green("✔")} Using #{@theme.bold(klass.module_name)}"
    end

    def cmd_set(line)
      match = line.match(/\Aset\s+(\S+)\s+(.+)\z/i)
      return @output.puts "Usage: set <OPTION> <value>" unless match

      with_module do
        @current.set(match[1], match[2])
        @output.puts "#{@theme.bold(match[1].upcase)} #{@theme.gray("=>")} #{match[2]}"
      end
    end

    def cmd_unset(line)
      name = line.split(/\s+/, 2)[1].to_s.strip
      return @output.puts "Usage: unset <OPTION>" if name.empty?

      with_module do
        @current.unset(name)
        @output.puts "#{@theme.bold(name.upcase)} #{@theme.gray("=>")} #{@theme.dim("(unset)")}"
      end
    end

    def cmd_show(line)
      target = line.split(/\s+/, 2)[1].to_s.strip.downcase

      case target
      when "modules" then show_modules
      when "options" then show_options
      else @output.puts "Usage: show modules | show options"
      end
    end

    def cmd_run
      with_module do
        @current.validate!
        render(Vexora::Mitre.attach(@current.run, @current.name))
      end
    end

    def cmd_back
      if @current
        @output.puts "#{@theme.green("✔")} Back to top level."
        @current = nil
      else
        @output.puts "#{@theme.gray("•")} Already at top level."
      end
    end

    def cmd_help
      @output.puts <<~HELP
        #{@theme.bold_white("Commands")}
        #{@theme.gray("─" * 58)}
          show modules              List available tool modules
          use <module>              Select a module
          show options              Show the selected module's options
          set <OPTION> <value>      Set an option
          unset <OPTION>            Clear an option
          run (or exploit)          Run the selected module
          back                      Deselect the current module
          help                      Show this help
          exit (or quit)            Leave the console
      HELP
    end

    def show_modules
      modules = Registry.modules

      @output.puts
      @output.puts "  #{@theme.bold_white("Modules")} #{@theme.gray("(#{modules.size})")}"
      @output.puts "  #{@theme.gray("─" * 78)}"
      modules.each do |klass|
        @output.puts "  #{@theme.cyan(klass.module_name.ljust(20))} #{@theme.gray(klass.description)}"
      end
      @output.puts
    end

    def show_options
      with_module do
        @output.puts
        @output.puts "  #{@theme.bold_white("Module options")} #{@theme.gray("(#{@current.name})")}"
        @output.puts "  #{@theme.gray("─" * 88)}"
        @output.puts "  #{@theme.gray(header_row)}"

        @current.options.each do |option|
          raw = option[:value].to_s
          display = raw.empty? ? "(unset)" : raw
          display = display.ljust(22)
          display = @theme.dim(display) if raw.empty?
          required = required_label(option[:required]).ljust(10)
          required = option[:required] ? @theme.green(required) : @theme.gray(required)

          @output.puts "  #{@theme.cyan(option[:name].ljust(18))}" \
                       "#{display}#{required}#{option[:description]}"
        end
        @output.puts
      end
    end

    def header_row
      "#{"Name".ljust(18)}#{"Current Setting".ljust(22)}#{"Required".ljust(10)}Description"
    end

    def render(result)
      if result.is_a?(Hash) && result[:error]
        @output.puts "#{@theme.red("[-]")} #{@theme.red(result[:error])}"
      else
        @output.puts highlight_json(JSON.pretty_generate(result))
      end
    end

    def highlight_json(json)
      return json unless @theme.enabled?

      json.gsub(JSON_TOKEN) do
        match = Regexp.last_match

        if match[1] && match[2]
          "#{@theme.cyan(match[1])}#{match[2]}"
        elsif match[1]
          @theme.green(match[1])
        elsif match[3]
          @theme.magenta(match[3])
        else
          @theme.yellow(match[4])
        end
      end
    end

    def required_label(required)
      required ? "yes" : "no"
    end

    def with_module
      unless @current
        @output.puts "#{@theme.yellow("•")} No module selected. Use 'use <module>' first."
        return
      end

      yield
    rescue Vexora::Error => e
      @output.puts "#{@theme.red("[-]")} #{e.message}"
    end

    def color_enabled?
      return false if ENV["NO_COLOR"] && !ENV["NO_COLOR"].empty?

      @output.respond_to?(:tty?) && @output.tty?
    end
  end
end
