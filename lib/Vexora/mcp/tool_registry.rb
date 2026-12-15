# frozen_string_literal: true

require "Vexora/mitre"

module Vexora
  module MCP
    # Converts the Vexora module registry into MCP tool definitions and
    # reusable module summaries.
    class ToolRegistry
      NUMERIC_OPTIONS = %w[
        LIMIT MAX_BUCKETS MAX_CONTAINERS MAX_DEPTH MAX_HOPS MAX_MAPS
        MAX_PAGES MAX_PRODUCTS MAX_REDIRECTS MAX_REPOS MAX_SCRIPTS
        MAX_SITEMAPS MAX_URLS PER_PRODUCT PORT TIMEOUT
      ].freeze
      BOOLEAN_OPTIONS = %w[SCAN_SCRIPTS TLS].freeze
      SENSITIVE_OPTIONS = %w[API_ID API_KEY API_SECRET TOKEN].freeze
      SCAN_ANNOTATIONS = {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true
      }.freeze
      READ_ONLY_ANNOTATIONS = {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      }.freeze

      def initialize(registry: Vexora::Registry)
        @registry = registry
      end

      def tools
        module_tools + utility_tools
      end

      def module_tools
        modules.map { |klass| module_tool(klass) }
      end

      def modules
        @registry.modules.sort_by(&:module_name)
      end

      def module_names
        modules.map(&:module_name)
      end

      def module_tool(klass)
        {
          name: klass.module_name,
          title: "Vexora: #{klass.module_name}",
          description: module_description(klass),
          inputSchema: input_schema(klass),
          annotations: SCAN_ANNOTATIONS
        }
      end

      def module_description(klass)
        description = "#{klass.description} Runs the `#{klass.module_name}` Vexora recon module."
        if %w[all report].include?(klass.module_name)
          description += " Long-running: runs other modules and may query many endpoints."
        end
        description
      end

      def input_schema(klass)
        properties = {}
        required = []

        klass.option_definitions.each do |name, option|
          properties[name] = property_schema(name, option)
          required << name if option.required
        end

        {
          type: "object",
          properties: properties,
          required: required,
          additionalProperties: false
        }
      end

      def property_schema(name, option)
        schema = { type: json_type(name, option), description: option.description }
        schema[:default] = option.default unless option.default.nil?
        schema[:minimum] = 1 if schema[:type] == "integer"
        schema[:writeOnly] = true if SENSITIVE_OPTIONS.include?(name)
        schema
      end

      def json_type(name, option)
        return "integer" if numeric_option?(name)
        return "boolean" if boolean_option?(name) || [true, false].include?(option.default)

        "string"
      end

      def numeric_option?(name)
        NUMERIC_OPTIONS.include?(name.to_s.upcase)
      end

      def boolean_option?(name)
        BOOLEAN_OPTIONS.include?(name.to_s.upcase)
      end

      def module_summary(klass)
        {
          name: klass.module_name,
          description: klass.description,
          options: options_for(klass),
          mitre: Vexora::Mitre.for_module(klass.module_name)
        }
      end

      def options_for(klass)
        klass.option_definitions.map do |name, option|
          {
            name: name,
            description: option.description,
            required: option.required,
            default: option.default,
            type: json_type(name, option)
          }
        end
      end

      def list_modules_payload
        {
          count: modules.size,
          modules: modules.map { |klass| module_summary(klass) }
        }
      end

      def utility_tools
        [list_modules_tool, module_info_tool, run_module_tool, console_tool]
      end

      def list_modules_tool
        {
          name: "list_modules",
          title: "Vexora: list modules",
          description: "List every Vexora recon module with its description, options and MITRE ATT&CK mapping.",
          inputSchema: { type: "object", properties: {}, additionalProperties: false },
          annotations: READ_ONLY_ANNOTATIONS
        }
      end

      def module_info_tool
        {
          name: "module_info",
          title: "Vexora: module info",
          description: "Return the options and MITRE mapping for one Vexora module.",
          inputSchema: {
            type: "object",
            properties: {
              module: {
                type: "string",
                enum: module_names,
                description: "Module name, e.g. secrets or wordpress"
              }
            },
            required: ["module"],
            additionalProperties: false
          },
          annotations: READ_ONLY_ANNOTATIONS
        }
      end

      def run_module_tool
        {
          name: "run_module",
          title: "Vexora: run a module",
          description: "Run any Vexora module by name with an arbitrary options object. " \
                       "Prefer the dedicated per-module tool when it exists.",
          inputSchema: {
            type: "object",
            properties: {
              module: {
                type: "string",
                enum: module_names,
                description: "Module name, e.g. security_headers"
              },
              options: {
                type: "object",
                description: "Module options; TARGET is required",
                additionalProperties: true
              }
            },
            required: ["module"],
            additionalProperties: false
          },
          annotations: SCAN_ANNOTATIONS
        }
      end

      def console_tool
        {
          name: "console",
          title: "Vexora: console script",
          description: "Run Vexora console commands separated by ';' and return the console output. " \
                       "Example: use security_headers; set TARGET https://example.com; run",
          inputSchema: {
            type: "object",
            properties: {
              script: {
                type: "string",
                description: "Console commands separated by ';'"
              }
            },
            required: ["script"],
            additionalProperties: false
          },
          annotations: SCAN_ANNOTATIONS
        }
      end
    end
  end
end
