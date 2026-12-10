# frozen_string_literal: true

require_relative "test_helper"

class WebsocketEndpointsScannerTest < Minitest::Test
  def test_extracts_websocket_endpoints
    scanner = Vexora::WebsocketEndpoints::Scanner.new("https://example.com")
    content = "const s = new WebSocket('wss://example.com/socket'); var u = 'ws://example.com/live';"
    resources = [{ url: "https://example.com/app.js", content: content }]

    result = scanner.send(:analyze, nil, resources)
    endpoints = result[:findings].map { |finding| finding[:endpoint] }

    assert_equal 2, result[:endpoints]
    assert_includes endpoints, "wss://example.com/socket"
    assert_includes endpoints, "ws://example.com/live"
    assert result[:findings].find { |finding| finding[:endpoint].start_with?("wss://") }[:secure]
  end

  def test_no_endpoints_when_none_referenced
    scanner = Vexora::WebsocketEndpoints::Scanner.new("https://example.com")

    result = scanner.send(:analyze, nil, [{ url: "https://example.com/", content: "var x = 1;" }])

    assert_empty result[:findings]
  end
end
