# frozen_string_literal: true

module ReconTool
  # Keeps track of every tool module that has been defined, and loads them from
  # the modules/ directory.
  module Registry
    MODULES_PATH = File.expand_path("../modules", __dir__)

    @modules = []

    class << self
      def register(klass)
        @modules << klass unless @modules.include?(klass)
      end

      attr_reader :modules

      def find(name)
        @modules.find { |klass| klass.module_name.casecmp(name.to_s).zero? }
      end

      # Loads every top-level module file. A module can pull in its own support
      # files (e.g. modules/datadog/scanner.rb) via require.
      def load_all(path = MODULES_PATH)
        Dir.glob(File.join(path, "*.rb")).sort.each { |file| require file }
      end
    end
  end
end
