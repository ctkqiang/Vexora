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
    server(messages.map { |message| JSON.generate(message) }.join("\n") + "\n")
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

    assert_equal Vexora::Registry.modules.size + 4, tools.size
    assert_includes names, "secrets"
    assert_includes names, "wordpress"
    assert_includes names, "all"
    assert_includes names, "report"
    assert_includes names, "list_modules"
    assert_includes names, "module_info"
    assert_includes names, "run_module"
    assert_includes names, "console"
  end

  def test_generates_module_input_schemas
    tools = exchange(INITIALIZE, request(2, "tools/list")).last.dig("result", "tools")
    secrets = tools.find { |tool| tool["name"] == "secrets" }
    wordpress = tools.find { |tool| tool["name"] == "wordpress" }
    crawler = tools.find { |tool| tool["name"] == "crawler" }

    assert_includes secrets.dig("inputSchema", "required"), "TARGET"
    assert_equal "boolean", secrets.dig("inputSchema", "properties", "SCAN_SCRIPTS", "type")
    assert_equal "integer", wordpress.dig("inputSchema", "properties", "TIMEOUT", "type")
    assert_equal "integer", crawler.dig("inputSchema", "properties", "MAX_PAGES", "type")
    mqtt = tools.find { |tool| tool["name"] == "mqtt" }
    ssh = tools.find { |tool| tool["name"] == "ssh" }
    assert_equal "boolean", mqtt.dig("inputSchema", "properties", "TLS", "type")
    assert_equal "integer", mqtt.dig("inputSchema", "properties", "PORT", "type")
    assert_equal "integer", ssh.dig("inputSchema", "properties", "PORT", "type")
    assert_equal "object", secrets.dig("inputSchema", "type")
    assert_equal false, secrets.dig("inputSchema", "additionalProperties")
  end

  def test_list_modules_tool_returns_the_complete_catalogue
    result = exchange(INITIALIZE, call_tool(2, "list_modules")).last["result"]
    payload = result["structuredContent"]

    assert_equal Vexora::Registry.modules.size, payload["count"]
    assert payload["modules"].any? { |mod| mod["name"] == "secrets" && !mod["mitre"].empty? }
    refute result["isError"]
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
    assert_equal ["T1539"], payload["mitre"].map { |technique| technique["id"] }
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

    assert_includes resources.map { |resource| resource["uri"] }, "vexora://mitre"

    read = exchange(INITIALIZE, request(3, "resources/read", "uri" => "vexora://mitre")).last
    text = read.dig("result", "contents", 0, "text")

    assert_includes text, "T1592.002"
    assert_includes text, "modules"
  end

  def test_prompts_list_and_get
    prompts = exchange(INITIALIZE, request(2, "prompts/list")).last.dig("result", "prompts")

    assert_equal "authorized_recon", prompts.first["name"]

    response = exchange(
      INITIALIZE,
      request(3, "prompts/get", "name" => "authorized_recon", "arguments" => { "target" => "example.com" })
    ).last
    text = response.dig("result", "messages", 0, "content", "text")

    assert_includes text, "example.com"
    assert_includes text, "authorized"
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
      JSON.generate(INITIALIZE) + "\n" +
      JSON.generate("jsonrpc" => "2.0", "method" => "notifications/initialized") + "\n"
    )

    assert_equal 1, responses.size
  end
end
