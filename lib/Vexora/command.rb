# frozen_string_literal: true

module Vexora
  # Runs a local system command and captures its output. Scanners accept a
  # runner so tests can replace this without shelling out.
  module Command
    Result = Struct.new(:stdout, :stderr, :status, keyword_init: true) do
      def success?
        status.to_i.zero?
      end

      def output
        [stdout, stderr].map(&:to_s).reject(&:empty?).join("\n")
      end
    end

    module_function

    def run(argv, timeout: 15)
      require "open3"
      require "timeout"

      stdout, stderr, status = Timeout.timeout(timeout) { Open3.capture3(*argv.map(&:to_s)) }
      Result.new(stdout: stdout.to_s, stderr: stderr.to_s, status: status.exitstatus)
    rescue Errno::ENOENT
      Result.new(stdout: "", stderr: "command not found: #{argv.first}", status: 127)
    rescue Errno::EACCES
      Result.new(stdout: "", stderr: "permission denied: #{argv.first}", status: 126)
    rescue Timeout::Error
      Result.new(stdout: "", stderr: "command timed out after #{timeout}s", status: 124)
    end
  end
end
