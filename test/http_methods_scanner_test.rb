# frozen_string_literal: true

require_relative "test_helper"

class HttpMethodsScannerTest < Minitest::Test
  FakeResponse = Struct.new(:code) do
    def [](_name)
      nil
    end
  end

  def scanner(url, **options)
    ReconTool::HttpMethods::Scanner.new(url, **options)
  end

  def test_enumerates_methods_and_flags_risky_ones
    routes = { "/" => { body: "ok", headers: { "Allow" => "GET, POST, OPTIONS" } } }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_equal 200, result[:methods]["GET"]
      assert_equal 200, result[:methods]["OPTIONS"]
      assert_equal "GET, POST, OPTIONS", result[:allow]
      assert_includes types, "options_allow"
      assert_includes types, "trace_enabled"
      assert_equal(["T1595.002"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_no_findings_when_options_and_trace_are_silent
    subject = scanner("https://example.com")
    findings = subject.send(:findings, FakeResponse.new("405"), FakeResponse.new("405"))

    assert_empty findings
  end
end
