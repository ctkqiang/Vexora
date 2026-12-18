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
        MAX_SITEMAPS MAX_STEPS MAX_URLS PER_PRODUCT PORT STEP TIMEOUT
      ].freeze
      BOOLEAN_OPTIONS = %w[REDACT SCAN_SCRIPTS TLS].freeze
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

      def module_brief(klass)
        {
          name: klass.module_name,
          description: klass.description,
          required_options: klass.option_definitions.select { |_name, option| option.required }.keys,
          option_names: klass.option_definitions.keys,
          mitre: Vexora::Mitre.for_module(klass.module_name)
        }
      end

      def search_modules_payload(query: nil, mitre: nil, limit: 25)
        keyword = query.to_s.strip.downcase
        technique = mitre.to_s.strip.downcase
        limit = 25 if limit.nil?
        limit = [[limit.to_i, 1].max, 100].min

        matches = modules.map do |klass|
          score = keyword_score(klass, keyword)
          next nil if !keyword.empty? && score.zero?

          score += 30 unless technique.empty?
          next nil if !technique.empty? && !mitre_matches?(klass, technique)

          [score, klass]
        end.compact
        matches = matches.sort_by { |score, klass| [-score, klass.module_name] }
        selected = matches.first(limit).map { |_score, klass| klass }

        {
          count: selected.size,
          total: matches.size,
          query: keyword,
          mitre: technique,
          modules: selected.map { |klass| module_brief(klass) }
        }
      end

      def mitre_matches?(klass, query)
        Vexora::Mitre.for_module(klass.module_name).any? do |technique|
          values = [technique[:id], technique[:name], technique[:tactic]]
          values.compact.any? { |value| value.to_s.downcase.include?(query) }
        end
      end

      def keyword_score(klass, keyword)
        return 1 if keyword.empty?

        score = 0
        score += 100 if klass.module_name.downcase == keyword
        score += 50 if klass.module_name.downcase.include?(keyword)
        score += 20 if description_text(klass).include?(keyword)
        score += 10 if option_text(klass).include?(keyword)
        score += 5 if mitre_text(klass).include?(keyword)
        score
      end

      def description_text(klass)
        klass.description.to_s.downcase
      end

      def option_text(klass)
        klass.option_definitions.map do |name, option|
          "#{name} #{option.description}"
        end.join(" ").downcase
      end

      def mitre_text(klass)
        Vexora::Mitre.for_module(klass.module_name).map do |technique|
          [technique[:id], technique[:name], technique[:tactic]].compact.join(" ")
        end.join(" ").downcase
      end

      def utility_tools
        [list_modules_tool, search_modules_tool, module_info_tool, run_module_tool, run_modules_tool, console_tool]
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

      def search_modules_tool
        {
          name: "search_modules",
          title: "Vexora: search modules",
          description: "Search Vexora recon modules by keyword and/or MITRE ATT&CK technique, tactic or name. " \
                       "Returns concise module summaries with required options and ATT&CK mappings.",
          inputSchema: {
            type: "object",
            properties: {
              query: {
                type: "string",
                description: "Keyword matched against module name, description, options and MITRE metadata"
              },
              mitre: {
                type: "string",
                description: "MITRE ATT&CK technique ID, name or tactic (e.g. T1046 or Discovery)"
              },
              limit: {
                type: "integer",
                minimum: 1,
                maximum: 100,
                default: 25,
                description: "Maximum number of modules to return"
              }
            },
            additionalProperties: false
          },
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

      def run_modules_tool
        {
          name: "run_modules",
          title: "Vexora: run multiple modules",
          description: "Run several Vexora modules sequentially with shared options and optional per-module " \
                       "overrides. Returns each module's result independently so one failure does not stop the batch.",
          inputSchema: {
            type: "object",
            properties: {
              modules: {
                type: "array",
                description: "Modules to run in order",
                minItems: 1,
                items: {
                  type: "object",
                  properties: {
                    module: {
                      type: "string",
                      enum: module_names,
                      description: "Module name, e.g. security_headers"
                    },
                    options: {
                      type: "object",
                      description: "Per-module options merged over the shared options",
                      additionalProperties: true
                    }
                  },
                  required: ["module"],
                  additionalProperties: false
                }
              },
              options: {
                type: "object",
                description: "Shared module options merged into each module (e.g. TARGET)",
                additionalProperties: true
              }
            },
            required: ["modules"],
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
