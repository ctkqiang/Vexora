# frozen_string_literal: true

require "json"

require_relative "test_helper"

class QuestdbScannerTest < Minitest::Test
  def routes(exec_status: 200, exec_body: nil)
    exec_body ||= JSON.generate(
      "query" => "SELECT 1",
      "columns" => [{ "name" => "1", "type" => "LONG" }],
      "dataset" => [[1]],
      "count" => 1
    )
    {
      "/" => { body: "<html><head><title>QuestDB</title></head></html>" },
      "/status" => { body: JSON.generate("status" => "Healthy", "version" => "7.3.2", "instance" => "qdb") },
      "/exec?query=SELECT%201" => { status: exec_status, body: exec_body }
    }
  end

  def test_detects_questdb_and_unauthenticated_select_canary
    FakeServer.serve(routes) do |server|
      scan = Vexora::Questdb::Scanner.new(server.url, timeout: 2).scan

      assert scan[:detected]
      assert scan[:console]
      assert_equal "7.3.2", scan[:version]
      assert scan[:query_ok]
      refute scan[:api_auth_required]

      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "questdb_detected"
      assert_includes types, "questdb_version_disclosed"
      assert_includes types, "questdb_console_exposed"
      assert_includes types, "questdb_http_api_unauthenticated"
      finding = scan[:findings].find { |entry| entry[:type] == "questdb_http_api_unauthenticated" }
      assert_equal "high", finding[:severity]
      assert_equal(["T1046", "T1592.002", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_reports_authentication_required_without_flagging_query_access
    FakeServer.serve(routes(exec_status: 401, exec_body: "Unauthorized")) do |server|
      scan = Vexora::Questdb::Scanner.new(server.url, timeout: 2).scan

      assert scan[:detected]
      refute scan[:query_ok]
      assert scan[:api_auth_required]
      refute_includes scan[:findings].map { |finding| finding[:type] }, "questdb_http_api_unauthenticated"
    end
  end

  def test_does_not_probe_exec_for_non_questdb_targets
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      scan = Vexora::Questdb::Scanner.new(server.url, timeout: 2).scan

      refute scan[:detected]
      assert_empty scan[:findings]
      assert(server.requests.none? { |path| path.start_with?("/exec") })
    end
  end

  def test_builds_default_port_9000_url_for_bare_hosts
    http = StubHTTP.new { |_request| nil }
    scan = Vexora::Questdb::Scanner.new("127.0.0.1", http: http, timeout: 1).scan

    assert_equal "http://127.0.0.1:9000", scan[:url]
  end
end
