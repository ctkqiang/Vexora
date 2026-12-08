# frozen_string_literal: true

require "json"

module ReconTool
  # Minimal Metasploit-style console:
  #
  #   recon > show modules
  #   recon > use datadog
  #   recon (datadog) > show options
  #   recon (datadog) > set TARGET https://example.com
  #   recon (datadog) > set RED_TEAM_NOTE authorized local pentest
  #   recon (datadog) > run
  class Console
    BANNER = <<~BANNER
      ReconTool console
      Type 'help' for a list of commands.
    BANNER

    def initialize(input: $stdin, output: $stdout)
      @input = input
      @output = output
      @current = nil
    end

    def start
      @output.puts BANNER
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

    # Runs a sequence of commands separated by ';' (used by `recontool -x`).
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
        @output.puts "Unknown command: #{command}. Type 'help' for a list of commands."
      end
    end

    private

    def prompt
      @current ? "recon (#{@current.name}) > " : "recon > "
    end

    def cmd_use(line)
      name = line.split(/\s+/, 2)[1].to_s.strip
      return @output.puts "Usage: use <module>" if name.empty?

      klass = Registry.find(name)
      return @output.puts "Unknown module: #{name}. Type 'show modules'." unless klass

      @current = klass.new
      @output.puts "Using #{klass.module_name}"
    end

    def cmd_set(line)
      match = line.match(/\Aset\s+(\S+)\s+(.+)\z/i)
      return @output.puts "Usage: set <OPTION> <value>" unless match

      with_module do
        @current.set(match[1], match[2])
        @output.puts "#{match[1].upcase} => #{match[2]}"
      end
    end

    def cmd_unset(line)
      name = line.split(/\s+/, 2)[1].to_s.strip
      return @output.puts "Usage: unset <OPTION>" if name.empty?

      with_module do
        @current.unset(name)
        @output.puts "#{name.upcase} => (unset)"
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
        render(@current.run)
      end
    end

    def cmd_back
      if @current
        @output.puts "Back to top level."
        @current = nil
      else
        @output.puts "Already at top level."
      end
    end

    def cmd_help
      @output.puts <<~HELP
        Commands:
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
      @output.puts
      @output.puts "Modules"
      @output.puts "======="
      @output.puts
      Registry.modules.each do |klass|
        @output.puts "  #{klass.module_name.ljust(16)} #{klass.description}"
      end
      @output.puts
    end

    def show_options
      with_module do
        @output.puts
        @output.puts "Module options (#{@current.name})"
        @output.puts
        @output.puts "  #{"Name".ljust(16)}#{"Current Setting".ljust(20)}#{"Required".ljust(10)}Description"
        @output.puts "  #{"-" * 15} #{"-" * 18} #{"-" * 8} #{"-" * 11}"
        @current.options.each do |option|
          value = option[:value].to_s
          value = "(unset)" if value.empty?

          name = option[:name].ljust(16)
          required = required_label(option[:required]).ljust(10)
          @output.puts "  #{name}#{value.ljust(20)}#{required}#{option[:description]}"
        end
        @output.puts
      end
    end

    def render(result)
      if result.is_a?(Hash) && result[:error]
        @output.puts "[-] #{result[:error]}"
      else
        @output.puts JSON.pretty_generate(result)
      end
    end

    def required_label(required)
      required ? "yes" : "no"
    end

    def with_module
      unless @current
        @output.puts "No module selected. Use 'use <module>' first."
        return
      end

      yield
    rescue ReconTool::Error => e
      @output.puts "[-] #{e.message}"
    end
  end
end
