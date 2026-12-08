# frozen_string_literal: true

module ReconTool
  # Immutable definition of a single module option (the "environment" a module
  # needs in order to run). Values live on the module instance, not here.
  Option = Struct.new(:name, :description, :required, :default, keyword_init: true)

  # Base class every tool inherits from. A tool declares its metadata and its
  # options at the class level, then implements #run:
  #
  #   class Datadog < ReconTool::Module
  #     describe "datadog", "Detect exposed Datadog SDKs"
  #     option "TARGET", description: "URL to scan", required: true
  #
  #     def run
  #       # ... return a Hash (rendered as JSON) or raise ReconTool::Error
  #     end
  #   end
  class Module
    class << self
      def inherited(subclass)
        super
        Registry.register(subclass)
      end

      # Class-level metadata.
      def describe(name, description, author: nil)
        @module_name = name
        @description = description
        @author = author
      end

      def module_name
        @module_name || name.to_s.split("::").last.downcase
      end

      attr_reader :description, :author

      # Option definitions declared by this module (and inherited by children).
      def option_definitions
        @option_definitions ||= superclass.respond_to?(:option_definitions) ? superclass.option_definitions.dup : {}
      end

      def option(name, description:, required: false, default: nil)
        key = name.to_s.upcase
        option_definitions[key] = Option.new(
          name: key,
          description: description,
          required: required,
          default: default
        )
      end
    end

    def initialize
      @values = {}
      apply_defaults
    end

    def name
      self.class.module_name
    end

    def set(name, value)
      key = normalize(name)
      unless self.class.option_definitions.key?(key)
        raise Error, "Unknown option '#{name}' for module '#{self.class.module_name}'"
      end

      @values[key] = value
    end

    def unset(name)
      set(name, nil)
    end

    def [](name)
      @values[normalize(name)]
    end

    # Returns the option table used by the console for `show options`.
    def options
      self.class.option_definitions.map do |key, definition|
        {
          name: definition.name,
          value: @values[key],
          required: definition.required,
          description: definition.description,
          default: definition.default
        }
      end
    end

    def missing_required_options
      self.class.option_definitions.select { |key, definition| definition.required && blank?(@values[key]) }.keys
    end

    def validate!
      missing = missing_required_options
      return if missing.empty?

      raise Error, "Missing required option(s): #{missing.join(", ")}"
    end

    def run
      raise NotImplementedError, "#{self.class} must implement #run"
    end

    private

    def apply_defaults
      self.class.option_definitions.each { |key, definition| @values[key] = definition.default }
    end

    def normalize(name)
      name.to_s.upcase
    end

    def blank?(value)
      value.nil? || (value.respond_to?(:empty?) && value.empty?)
    end
  end
end
