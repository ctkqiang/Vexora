# frozen_string_literal: true

require "json"
require "stringio"

require "Vexora"
require "Vexora/mcp/tool_registry"

module Vexora
  module MCP
    # Minimal, dependency-free MCP server over stdio.
    #
    # Supports the MCP initialize handshake, tools, resources and prompts.
    # Protocol output is written to @output only; module stdout is captured so
    # scanners or the run-all logger cannot corrupt the JSON-RPC stream.
    class Server
      PROTOCOL_VERSIONS = %w[2024-11-05 2025-03-26 2025-06-18 2025-11-25].freeze
      DEFAULT_PROTOCOL = "2025-06-18"
      README_PATH = File.expand_path("../../../README.md", __dir__)
      CHANGELOG_PATH = File.expand_path("../../../CHANGELOG.md", __dir__)
      INSTRUCTIONS = <<~TEXT.strip
        Vexora is a modular reconnaissance toolkit for authorized security testing.
        Only scan systems you own or have explicit written permission to assess.
        Use search_modules or list_modules to find modules and module_info for options,
        then call a module tool with TARGET. Use run_module or run_modules for generic
        single or batched runs, and console for scripted sessions. Every tool returns
        JSON with a module-level `mitre` mapping; findings may also carry per-finding
        MITRE ATT&CK techniques. Read resources for the module/MITRE catalog and use
        prompts for guided, authorized workflows.
      TEXT

      def initialize(input: $stdin, output: $stdout, registry: Vexora::Registry, capture_stdout: true)
        @input = input
        @output = output
        @registry = registry
        @tools = ToolRegistry.new(registry: registry)
        @capture_stdout = capture_stdout
      end

      def run
        @input.each_line do |line|
          line = line.strip
          next if line.empty?

          response = handle_line(line)
          write(response) if response
        end
      end

      def handle_line(line)
        handle(JSON.parse(line))
      rescue JSON::ParserError
        error_response(nil, -32_700, "Parse error")
      end

      def handle(message)
        return error_response(nil, -32_600, "Invalid Request") unless valid_request?(message)

        id = message["id"]
        method = message["method"].to_s
        params = message["params"].is_a?(Hash) ? message["params"] : {}
        return nil if id.nil?

        case method
        when "initialize" then result_response(id, initialize_result(params))
        when "ping" then result_response(id, {})
        when "tools/list" then result_response(id, { tools: @tools.tools })
        when "tools/call" then result_response(id, call_tool(params))
        when "resources/list" then result_response(id, { resources: resources })
        when "resources/templates/list" then result_response(id, { resourceTemplates: resource_templates })
        when "resources/read" then read_resource_response(id, params)
        when "prompts/list" then result_response(id, { prompts: prompts })
        when "prompts/get" then prompt_response(id, params)
        when "logging/setLevel" then result_response(id, {})
        else error_response(id, -32_601, "Method not found: #{method}")
        end
      rescue StandardError => e
        error_response(message.is_a?(Hash) ? message["id"] : nil, -32_603, "Internal error: #{e.message}")
      end

      private

      def valid_request?(message)
        message.is_a?(Hash) && message["jsonrpc"] == "2.0" && message["method"].is_a?(String)
      end

      def initialize_result(params)
        requested = params["protocolVersion"].to_s

        {
          protocolVersion: PROTOCOL_VERSIONS.include?(requested) ? requested : DEFAULT_PROTOCOL,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false }
          },
          serverInfo: {
            name: "vexora",
            version: Vexora::VERSION
          },
          instructions: INSTRUCTIONS
        }
      end

      def call_tool(params)
        name = params["name"].to_s.sub(/\Avexora_/, "")
        arguments = params["arguments"].is_a?(Hash) ? params["arguments"] : {}

        case name
        when "list_modules"
          tool_result(@tools.list_modules_payload)
        when "search_modules"
          search_modules_result(arguments)
        when "module_info"
          module_info_result(arguments)
        when "run_module"
          run_named_module(arguments["module"], arguments["options"])
        when "run_modules"
          run_modules_result(arguments)
        when "console"
          console_result(arguments["script"])
        else
          klass = @registry.find(name)
          return tool_error("Unknown tool: #{name}") unless klass

          run_klass(klass, arguments)
        end
      end

      def search_modules_result(arguments)
        limit = arguments["limit"]
        limit = limit.is_a?(Integer) ? limit : limit.to_s.to_i
        limit = nil if limit <= 0
        payload = @tools.search_modules_payload(
          query: arguments["query"],
          mitre: arguments["mitre"],
          limit: limit
        )
        tool_result(payload)
      end

      def module_info_result(arguments)
        name = arguments["module"].to_s
        klass = @registry.find(name)
        return tool_error("Unknown module: #{name}") unless klass

        tool_result(@tools.module_summary(klass))
      end

      def run_named_module(name, options)
        module_name = name.to_s
        klass = @registry.find(module_name)
        return tool_error("Unknown module: #{module_name}") unless klass

        run_klass(klass, options.is_a?(Hash) ? options : {})
      end

      def run_klass(klass, arguments)
        outcome = execute_klass(klass, arguments)
        return tool_error(outcome[:error]) if outcome[:error]

        tool_result(outcome[:result], is_error: outcome[:is_error])
      end

      def execute_klass(klass, arguments)
        mod = klass.new
        arguments.each do |name, value|
          next if value.nil?

          mod.set(name, normalize_value(name, value))
        end
        mod.validate!

        result = with_stdout_captured { mod.run }
        result = Vexora::Mitre.attach(result, klass.module_name)
        { result: result, is_error: result.is_a?(Hash) && result[:error] }
      rescue Vexora::Error => e
        { error: e.message }
      rescue StandardError => e
        { error: "#{e.class}: #{e.message}" }
      end

      def run_modules_result(arguments)
        entries = arguments["modules"]
        return tool_error("modules must be a non-empty array") unless entries.is_a?(Array) && !entries.empty?

        shared = arguments["options"].is_a?(Hash) ? arguments["options"] : {}
        results = entries.map { |entry| run_batch_entry(entry, shared) }
        succeeded = results.count { |entry| entry[:ok] }

        tool_result({
                      count: results.size,
                      succeeded: succeeded,
                      failed: results.size - succeeded,
                      results: results
                    })
      end

      def run_batch_entry(entry, shared)
        unless entry.is_a?(Hash)
          return { module: nil, ok: false, error: "Each module entry must be an object with a module name" }
        end

        name = entry["module"].to_s
        klass = @registry.find(name)
        return { module: name, ok: false, error: "Unknown module: #{name}" } unless klass

        per_module = entry["options"].is_a?(Hash) ? entry["options"] : {}
        outcome = execute_klass(klass, shared.merge(per_module))
        if outcome[:error]
          { module: klass.module_name, ok: false, error: outcome[:error] }
        else
          { module: klass.module_name, ok: !outcome[:is_error], result: outcome[:result] }
        end
      end

      def normalize_value(name, value)
        return value.to_i if @tools.numeric_option?(name)

        if @tools.boolean_option?(name)
          return value if [true, false].include?(value)

          return %w[1 true yes y on].include?(value.to_s.strip.downcase)
        end

        value
      end

      def console_result(script)
        script = script.to_s
        return tool_error("script is required") if script.strip.empty?

        output = StringIO.new
        console = Vexora::Console.new(input: StringIO.new(""), output: output)
        console.run_script(script)

        tool_result({ output: output.string })
      rescue Vexora::Error => e
        tool_error(e.message)
      rescue StandardError => e
        tool_error("#{e.class}: #{e.message}")
      end

      def tool_result(data, is_error: false)
        structured = data.is_a?(Hash) ? data : { result: data }
        text = JSON.pretty_generate(structured)

        {
          content: [{ type: "text", text: text }],
          structuredContent: structured,
          isError: is_error
        }
      end

      def tool_error(message)
        payload = { error: message }

        {
          content: [{ type: "text", text: JSON.pretty_generate(payload) }],
          structuredContent: payload,
          isError: true
        }
      end

      def resources
        [
          {
            uri: "vexora://modules",
            name: "Vexora modules",
            description: "Every module with options and MITRE ATT&CK mappings, as JSON.",
            mimeType: "application/json"
          },
          {
            uri: "vexora://mitre",
            name: "Vexora MITRE ATT&CK mapping",
            description: "Complete technique reference and module-to-technique index, as JSON.",
            mimeType: "application/json"
          },
          {
            uri: "vexora://readme",
            name: "Vexora README",
            description: "Usage, module catalogue and examples.",
            mimeType: "text/markdown"
          },
          {
            uri: "vexora://version",
            name: "Vexora version",
            description: "Server name and version as JSON.",
            mimeType: "application/json"
          },
          {
            uri: "vexora://changelog",
            name: "Vexora changelog",
            description: "Release history and notable changes.",
            mimeType: "text/markdown"
          }
        ]
      end

      def resource_templates
        [
          {
            uriTemplate: "vexora://modules/{module}",
            name: "Vexora module details",
            description: "Options, defaults and MITRE mapping for one module, as JSON.",
            mimeType: "application/json"
          },
          {
            uriTemplate: "vexora://mitre/{technique}",
            name: "Vexora MITRE technique",
            description: "Technique metadata and the modules mapped to it, as JSON.",
            mimeType: "application/json"
          }
        ]
      end

      def read_resource_response(id, params)
        uri = params["uri"].to_s

        case uri
        when "vexora://modules"
          result_response(id, resource_content(uri, "application/json", @tools.list_modules_payload))
        when "vexora://mitre"
          payload = {
            techniques: Vexora::Mitre::TECHNIQUES,
            modules: Vexora::Mitre::MODULE_TECHNIQUES,
            aggregators: Vexora::Mitre::AGGREGATORS
          }
          result_response(id, resource_content(uri, "application/json", payload))
        when "vexora://readme"
          text = File.exist?(README_PATH) ? File.read(README_PATH) : "README not found at #{README_PATH}"
          result_response(id, resource_content(uri, "text/markdown", text))
        when "vexora://version"
          payload = { name: "Vexora", version: Vexora::VERSION }
          result_response(id, resource_content(uri, "application/json", payload))
        when "vexora://changelog"
          text = File.exist?(CHANGELOG_PATH) ? File.read(CHANGELOG_PATH) : "CHANGELOG not found at #{CHANGELOG_PATH}"
          result_response(id, resource_content(uri, "text/markdown", text))
        when %r{\Avexora://modules/([^/]+)\z}
          module_name = Regexp.last_match(1)
          klass = @registry.find(module_name)
          return error_response(id, -32_602, "Unknown resource: #{uri}") unless klass

          result_response(id, resource_content(uri, "application/json", @tools.module_summary(klass)))
        when %r{\Avexora://mitre/([^/]+)\z}
          technique_id = Regexp.last_match(1).to_s.upcase
          technique = Vexora::Mitre::TECHNIQUES[technique_id]
          return error_response(id, -32_602, "Unknown resource: #{uri}") unless technique

          modules = Vexora::Mitre::MODULE_TECHNIQUES.select { |_name, ids| ids.include?(technique_id) }.keys.sort
          payload = {
            id: technique_id,
            name: technique[:name],
            tactic: technique[:tactic],
            modules: modules
          }
          result_response(id, resource_content(uri, "application/json", payload))
        else
          error_response(id, -32_602, "Unknown resource: #{uri}")
        end
      end

      def resource_content(uri, mime_type, payload)
        text = mime_type == "application/json" ? JSON.pretty_generate(payload) : payload.to_s

        {
          contents: [
            {
              uri: uri,
              mimeType: mime_type,
              text: text
            }
          ]
        }
      end

      def prompts
        [
          {
            name: "authorized_recon",
            title: "Authorized reconnaissance",
            description: "Plan a Vexora recon run for a target you are authorized to assess.",
            arguments: [
              {
                name: "target",
                description: "Target URL, domain or IP address",
                required: true
              }
            ]
          },
          {
            name: "web_recon",
            title: "Web application reconnaissance",
            description: "Plan a web-focused Vexora workflow covering fingerprinting, headers, " \
                         "secrets, APIs and exposed files.",
            arguments: [
              {
                name: "target",
                description: "Authorized target URL",
                required: true
              }
            ]
          },
          {
            name: "exposed_panels_recon",
            title: "Exposed panels and services review",
            description: "Plan checks for exposed admin panels, Actuator, Grafana, QuestDB, " \
                         "Kubernetes, Prometheus and common services.",
            arguments: [
              {
                name: "target",
                description: "Authorized target URL or host",
                required: true
              }
            ]
          },
          {
            name: "local_radio_recon",
            title: "Local Wi-Fi and Bluetooth inventory",
            description: "Plan a read-only local radio inventory on an authorized machine.",
            arguments: [
              {
                name: "interface",
                description: "Local interface or scope label (e.g. en0, hci0, local)",
                required: true
              }
            ]
          }
        ]
      end

      def prompt_response(id, params)
        payload = prompt_result(params)
        return error_response(id, -32_602, "Unknown prompt: #{params["name"]}") unless payload

        result_response(id, payload)
      end

      def prompt_result(params)
        name = params["name"].to_s
        args = params["arguments"].is_a?(Hash) ? params["arguments"] : {}
        target = args["target"].to_s
        target = "(target not supplied)" if target.empty?
        interface = args["interface"].to_s
        interface = "(interface not supplied)" if interface.empty?

        case name
        when "authorized_recon"
          prompt_payload(
            "Authorized reconnaissance plan",
            "Only proceed if you are authorized to test #{target}. " \
            "Use list_modules to choose tools, run non-invasive modules first, " \
            "then summarize findings, MITRE ATT&CK techniques and evidence."
          )
        when "web_recon"
          prompt_payload(
            "Web reconnaissance plan",
            "Only proceed if you are authorized to test #{target}. " \
            "Start with tech_fingerprint, security_headers, cookies and secrets, then check endpoints, " \
            "swagger, open_redirect, vcs_dirs and backup_files. Use search_modules to confirm options, " \
            "run checks with run_modules or individual tools, and summarize findings with MITRE ATT&CK mapping."
          )
        when "exposed_panels_recon"
          prompt_payload(
            "Exposed panels and services plan",
            "Only proceed if you are authorized to test #{target}. " \
            "Check exposed_services, spring_actuator, grafana, kibana, prometheus, questdb, k8s_dashboard, " \
            "docker, swagger, jenkins, vcs_dirs and backup_files. Prefer read-only checks, avoid mutating " \
            "endpoints, and summarize exposed surfaces, unauthenticated APIs and remediation guidance."
          )
        when "local_radio_recon"
          prompt_payload(
            "Local radio inventory plan",
            "Only inventory radios on a machine you are authorized to assess. " \
            "Use wifi with TARGET=#{interface} and bluetooth with TARGET=#{interface} (or default/hci0). " \
            "Summarize nearby Wi-Fi risks, adapter discoverability and pairing state without changing settings."
          )
        end
      end

      def prompt_payload(description, text)
        {
          description: description,
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: text
              }
            }
          ]
        }
      end

      def with_stdout_captured
        return yield unless @capture_stdout

        original = $stdout
        begin
          $stdout = StringIO.new
          yield
        ensure
          $stdout = original
        end
      end

      def result_response(id, result)
        { jsonrpc: "2.0", id: id, result: result }
      end

      def error_response(id, code, message)
        { jsonrpc: "2.0", id: id, error: { code: code, message: message } }
      end

      def write(message)
        @output.puts(JSON.generate(message))
        @output.flush
      end
    end
  end
end
