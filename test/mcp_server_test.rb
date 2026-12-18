# frozen_string_literal: true

require "json"
require "tmpdir"

require_relative "test_helper"
require "Vexora/mcp"

class McpServerTest < Minitest::Test
  INITIALIZE = {
    "jsonrpc" => "2.0",
    "id" => 1,
    "method" => "initialize",
    "params" => {
      "protocolVersion" => "2025-06-18",
      "capabilities" => {},
      "clientInfo" => { "name" => "minitest", "version" => "1.0.0" }
    }
  }.freeze

  def server(input)
    output = StringIO.new
    Vexora::MCP::Server.new(input: StringIO.new(input), output: output).run
    output.string.lines.map { |line| JSON.parse(line) }
  end

  def exchange(*messages)
    server(messages.map { |message| JSON.generate(message) }.join("\n").concat("\n"))
  end

  def request(id, method, params = {})
    { "jsonrpc" => "2.0", "id" => id, "method" => method, "params" => params }
  end

  def call_tool(id, name, arguments = {})
    request(id, "tools/call", { "name" => name, "arguments" => arguments })
  end

  def test_initialize_handshake
    response = exchange(INITIALIZE).first["result"]

    assert_equal "2025-06-18", response["protocolVersion"]
    assert_equal "vexora", response.dig("serverInfo", "name")
    assert_equal Vexora::VERSION, response.dig("serverInfo", "version")
    assert response.dig("capabilities", "tools")
    assert_includes response["instructions"], "authorized"
  end

  def test_negotiates_a_supported_protocol_and_falls_back
    response = exchange(INITIALIZE.merge("params" => { "protocolVersion" => "2025-03-26" })).first
    assert_equal "2025-03-26", response.dig("result", "protocolVersion")

    fallback = exchange(INITIALIZE.merge("params" => { "protocolVersion" => "1999-01-01" })).first
    assert_equal "2025-06-18", fallback.dig("result", "protocolVersion")
  end

  def test_lists_every_module_plus_utility_tools
    responses = exchange(INITIALIZE, request(2, "tools/list"))
    tools = responses.last.dig("result", "tools")
    names = tools.map { |tool| tool["name"] }

    assert_equal Vexora::Registry.modules.size + 6, tools.size
    assert_includes names, "secrets"
    assert_includes names, "wordpress"
    assert_includes names, "all"
    assert_includes names, "report"
    assert_includes names, "list_modules"
    assert_includes names, "search_modules"
    assert_includes names, "module_info"
    assert_includes names, "run_module"
    assert_includes names, "run_modules"
    assert_includes names, "console"
  end

  def test_generates_module_input_schemas
    tools = exchange(INITIALIZE, request(2, "tools/list")).last.dig("result", "tools")
    secrets = tools.find { |tool| tool["name"] == "secrets" }
    wordpress = tools.find { |tool| tool["name"] == "wordpress" }
    crawler = tools.find { |tool| tool["name"] == "crawler" }

    assert_includes secrets.dig("inputSchema", "required"), "TARGET"
    assert_equal "boolean", secrets.dig("inputSchema", "properties", "SCAN_SCRIPTS", "type")
    assert_equal "boolean", secrets.dig("inputSchema", "properties", "REDACT", "type")
    assert_equal false, secrets.dig("inputSchema", "properties", "REDACT", "default")
    assert_equal "integer", wordpress.dig("inputSchema", "properties", "TIMEOUT", "type")
    assert_equal "integer", crawler.dig("inputSchema", "properties", "MAX_PAGES", "type")
    mqtt = tools.find { |tool| tool["name"] == "mqtt" }
    ssh = tools.find { |tool| tool["name"] == "ssh" }
    assert_equal "boolean", mqtt.dig("inputSchema", "properties", "TLS", "type")
    assert_equal "integer", mqtt.dig("inputSchema", "properties", "PORT", "type")
    assert_equal "integer", ssh.dig("inputSchema", "properties", "PORT", "type")
    ii2bleed = tools.find { |tool| tool["name"] == "ii2bleed" }
    assert_equal "integer", ii2bleed.dig("inputSchema", "properties", "STEP", "type")
    assert_equal "integer", ii2bleed.dig("inputSchema", "properties", "MAX_STEPS", "type")
    assert_equal "object", secrets.dig("inputSchema", "type")
    assert_equal false, secrets.dig("inputSchema", "additionalProperties")
  end

  def test_list_modules_tool_returns_the_complete_catalogue
    result = exchange(INITIALIZE, call_tool(2, "list_modules")).last["result"]
    payload = result["structuredContent"]

    assert_equal Vexora::Registry.modules.size, payload["count"]
    assert(payload["modules"].any? { |mod| mod["name"] == "secrets" && !mod["mitre"].empty? })
    refute result["isError"]
  end

  def test_search_modules_filters_by_keyword_mitre_and_limit
    keyword = exchange(INITIALIZE, call_tool(2, "search_modules", "query" => "grafana")).last["result"]
    payload = keyword["structuredContent"]

    refute keyword["isError"]
    assert_includes payload["modules"].map { |mod| mod["name"] }, "grafana"
    assert_equal payload["count"], payload["modules"].size
    assert(payload["modules"].all? { |mod| mod.key?("required_options") && mod.key?("option_names") })

    mitre = exchange(INITIALIZE, call_tool(3, "search_modules", "mitre" => "T1046")).last["result"]
    mitre_payload = mitre["structuredContent"]
    assert_includes mitre_payload["modules"].map { |mod| mod["name"] }, "exposed_services"
    assert(mitre_payload["modules"].all? do |mod|
      mod["mitre"].any? { |technique| technique["id"] == "T1046" }
    end)

    limited = exchange(INITIALIZE, call_tool(4, "search_modules", "query" => "recon", "limit" => 2)).last["result"]
    limited_payload = limited["structuredContent"]
    assert_operator limited_payload["count"], :<=, 2
    assert_operator limited_payload["total"], :>=, limited_payload["count"]

    empty = exchange(INITIALIZE, call_tool(5, "search_modules", "query" => "no-such-module-xyz")).last["result"]
    assert_equal 0, empty["structuredContent"]["count"]
    assert_empty empty["structuredContent"]["modules"]
  end

  def test_accepts_a_vexora_prefixed_tool_alias
    result = exchange(INITIALIZE, call_tool(2, "vexora_list_modules")).last["result"]

    refute result["isError"]
    assert_equal Vexora::Registry.modules.size, result["structuredContent"]["count"]
  end

  def test_module_info_tool_returns_options_and_mitre
    result = exchange(INITIALIZE, call_tool(2, "module_info", "module" => "cookies")).last["result"]
    payload = result["structuredContent"]

    assert_equal "cookies", payload["name"]
    assert_includes payload["options"].map { |option| option["name"] }, "TARGET"
    assert_equal(["T1539"], payload["mitre"].map { |technique| technique["id"] })
  end

  def test_runs_a_module_tool_end_to_end
    FakeServer.serve("/" => { body: "<html></html>" }) do |fake|
      result = exchange(INITIALIZE, call_tool(2, "security_headers", "TARGET" => fake.url)).last["result"]
      payload = result["structuredContent"]

      refute result["isError"]
      assert payload["findings"].any?
      assert_includes payload["mitre"].map { |technique| technique["id"] }, "T1592.002"
    end
  end

  def test_generic_run_module_tool
    FakeServer.serve("/" => { body: "<html></html>" }) do |fake|
      message = call_tool(2, "run_module", "module" => "security_headers",
                                           "options" => { "TARGET" => fake.url })
      result = exchange(INITIALIZE, message).last["result"]

      refute result["isError"]
      assert result["structuredContent"]["findings"].any?
    end
  end

  def test_run_modules_batch_merges_shared_and_per_module_options
    FakeServer.serve("/" => { body: "<html></html>", headers: { "Set-Cookie" => "sid=abc; Path=/" } }) do |fake|
      message = call_tool(
        2, "run_modules",
        "options" => { "TARGET" => fake.url },
        "modules" => [
          { "module" => "security_headers" },
          { "module" => "cookies", "options" => { "TARGET" => fake.url } }
        ]
      )
      result = exchange(INITIALIZE, message).last["result"]
      payload = result["structuredContent"]

      refute result["isError"]
      assert_equal 2, payload["count"]
      assert_equal 2, payload["succeeded"]
      assert_equal 0, payload["failed"]
      assert_equal(%w[security_headers cookies], payload["results"].map { |entry| entry["module"] })
      assert(payload["results"].all? { |entry| entry["ok"] && entry["result"]["findings"].any? })
    end
  end

  def test_run_modules_batch_reports_per_module_failures
    message = call_tool(
      2, "run_modules",
      "options" => {},
      "modules" => [
        { "module" => "security_headers" },
        { "module" => "does_not_exist" }
      ]
    )
    result = exchange(INITIALIZE, message).last["result"]
    payload = result["structuredContent"]

    refute result["isError"]
    assert_equal 2, payload["count"]
    assert_equal 0, payload["succeeded"]
    assert_equal 2, payload["failed"]
    assert_includes payload["results"][0]["error"], "Missing required option"
    assert_includes payload["results"][1]["error"], "Unknown module"

    invalid = exchange(INITIALIZE, call_tool(3, "run_modules", "modules" => [])).last["result"]
    assert invalid["isError"]
    assert_includes invalid["content"].first["text"], "non-empty array"
  end

  def test_missing_required_options_are_tool_errors
    result = exchange(INITIALIZE, call_tool(2, "security_headers")).last["result"]

    assert result["isError"]
    assert_includes result["content"].first["text"], "Missing required option"
  end

  def test_console_tool_runs_a_script
    FakeServer.serve("/" => { body: "<html></html>" }) do |fake|
      script = "use security_headers; set TARGET #{fake.url}; run"
      result = exchange(INITIALIZE, call_tool(2, "console", "script" => script)).last["result"]

      assert_includes result["structuredContent"]["output"], '"findings"'
      refute result["isError"]
    end
  end

  def test_all_tool_keeps_the_protocol_stream_clean
    FakeServer.serve("/" => { body: "<html></html>" }) do |fake|
      Dir.mktmpdir do |dir|
        message = call_tool(
          2,
          "all",
          "TARGET" => fake.url,
          "ONLY" => "security_headers",
          "OUTPUT_DIR" => dir
        )

        responses = exchange(INITIALIZE, message)
        result = responses.last["result"]

        assert_equal 2, responses.size
        refute result["isError"]
        assert_equal 1, result["structuredContent"]["modules_run"]
      end
    end
  end

  def test_resources_list_and_read
    responses = exchange(INITIALIZE, request(2, "resources/list"))
    resources = responses.last.dig("result", "resources")
    uris = resources.map { |resource| resource["uri"] }

    assert_includes uris, "vexora://mitre"
    assert_includes uris, "vexora://version"
    assert_includes uris, "vexora://changelog"

    read = exchange(INITIALIZE, request(3, "resources/read", "uri" => "vexora://mitre")).last
    text = read.dig("result", "contents", 0, "text")

    assert_includes text, "T1592.002"
    assert_includes text, "modules"

    version = exchange(INITIALIZE, request(4, "resources/read", "uri" => "vexora://version")).last
    assert_equal Vexora::VERSION, JSON.parse(version.dig("result", "contents", 0, "text"))["version"]

    changelog = exchange(INITIALIZE, request(5, "resources/read", "uri" => "vexora://changelog")).last
    assert_includes changelog.dig("result", "contents", 0, "text"), "Changelog"
  end

  def test_resource_templates_and_template_reads
    templates = exchange(INITIALIZE, request(2, "resources/templates/list")).last.dig("result", "resourceTemplates")
    assert_equal(%w[vexora://modules/{module} vexora://mitre/{technique}],
                 templates.map { |template| template["uriTemplate"] })

    module_read = exchange(INITIALIZE, request(3, "resources/read", "uri" => "vexora://modules/cookies")).last
    payload = JSON.parse(module_read.dig("result", "contents", 0, "text"))
    assert_equal "cookies", payload["name"]
    assert_includes payload["options"].map { |option| option["name"] }, "TARGET"

    technique_read = exchange(INITIALIZE, request(4, "resources/read", "uri" => "vexora://mitre/T1539")).last
    technique = JSON.parse(technique_read.dig("result", "contents", 0, "text"))
    assert_equal "T1539", technique["id"]
    assert_includes technique["modules"], "cookies"
    assert_equal "Steal Web Session Cookie", technique["name"]

    missing_module = exchange(INITIALIZE, request(5, "resources/read", "uri" => "vexora://modules/nope")).last
    assert_equal(-32_602, missing_module.dig("error", "code"))

    missing_technique = exchange(INITIALIZE, request(6, "resources/read", "uri" => "vexora://mitre/T9999")).last
    assert_equal(-32_602, missing_technique.dig("error", "code"))
  end

  def test_prompts_list_and_get
    prompts = exchange(INITIALIZE, request(2, "prompts/list")).last.dig("result", "prompts")
    names = prompts.map { |prompt| prompt["name"] }

    assert_equal "authorized_recon", prompts.first["name"]
    assert_equal %w[authorized_recon web_recon exposed_panels_recon local_radio_recon], names

    response = exchange(
      INITIALIZE,
      request(3, "prompts/get", "name" => "authorized_recon", "arguments" => { "target" => "example.com" })
    ).last
    text = response.dig("result", "messages", 0, "content", "text")

    assert_includes text, "example.com"
    assert_includes text, "authorized"

    web = exchange(
      INITIALIZE,
      request(4, "prompts/get", "name" => "web_recon", "arguments" => { "target" => "web.example.com" })
    ).last
    assert_includes web.dig("result", "messages", 0, "content", "text"), "web.example.com"

    radio = exchange(
      INITIALIZE,
      request(5, "prompts/get", "name" => "local_radio_recon", "arguments" => { "interface" => "en0" })
    ).last
    radio_text = radio.dig("result", "messages", 0, "content", "text")
    assert_includes radio_text, "en0"
    assert_includes radio_text, "wifi"
    assert_includes radio_text, "bluetooth"

    unknown = exchange(INITIALIZE, request(6, "prompts/get", "name" => "nope")).last
    assert_equal(-32_602, unknown.dig("error", "code"))
  end

  def test_unknown_method_and_unknown_tool
    method_error = exchange(INITIALIZE, request(2, "nope")).last["error"]
    assert_equal(-32_601, method_error["code"])

    tool_error = exchange(INITIALIZE, call_tool(3, "does_not_exist")).last["result"]
    assert tool_error["isError"]
    assert_includes tool_error["content"].first["text"], "Unknown tool"
  end

  def test_parse_error_and_notifications
    parse_error = server("not json\n").first["error"]
    assert_equal(-32_700, parse_error["code"])

    responses = server(
      "#{JSON.generate(INITIALIZE)}\n#{JSON.generate("jsonrpc" => "2.0", "method" => "notifications/initialized")}\n"
    )

    assert_equal 1, responses.size
  end
end
