# frozen_string_literal: true

require_relative "test_helper"

class DatadogScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Datadog::Scanner.new(url, **options)
  end

  def test_normalize_url_adds_https_when_missing
    subject = scanner("example.com")

    assert_equal "https://example.com", subject.instance_variable_get(:@url)
  end

  def test_detects_the_signature_categories
    body = <<~JS
      window.DD_RUM.init({ clientToken: 'pub1234567890abcdef1234567890abcd',
        applicationId: '12345678-1234-1234-1234-1234567890ab' });
      window.DD_LOGS.init({});
      sessionReplaySampleRate: 100;
      fetch("https://browser-intake-datadoghq.com/api/v2/rum");
    JS

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      findings = result[:findings]

      assert result[:datadog_detected]
      assert findings[:rum_sdk][:matches].any?
      assert findings[:logs_sdk][:matches].any?
      assert findings[:session_replay][:matches].any?
      assert findings[:intake_endpoints][:matches].any?
      assert_equal "pub1234567890abcdef1234567890abcd", findings[:credentials][:matches].first
    end
  end

  def test_findings_carry_mitre_techniques
    body = "window.DD_RUM.init({ clientToken: 'pub1234567890abcdef1234567890abcd' });"

    FakeServer.serve("/" => { body: body }) do |server|
      findings = scanner(server.url).scan[:findings]

      assert_equal(["T1592.002"], findings[:rum_sdk][:mitre].map { |m| m[:id] })
      assert_includes findings[:credentials][:mitre].map { |m| m[:id] }, "T1528"
    end
  end

  def test_detects_apm_headers
    routes = { "/" => { body: "<html></html>", headers: { "x-datadog-trace-id" => "123" } } }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert result[:datadog_detected]
      assert_equal "123", result[:findings][:apm_headers][:matches]["x-datadog-trace-id"]
      assert_equal(["T1592.002"], result[:findings][:apm_headers][:mitre].map { |m| m[:id] })
    end
  end

  def test_no_datadog_signals
    FakeServer.serve("/" => { body: "<html>nothing to see here</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:datadog_detected]
      assert_empty result[:findings]
    end
  end

  def test_too_many_redirects
    routes = { "/" => { status: 302, headers: { "Location" => "/" }, body: "" } }

    FakeServer.serve(routes) do |server|
      result = nil
      _out, err = capture_io { result = scanner(server.url, max_redirects: 1).scan }

      assert_equal "Failed to retrieve page", result[:error]
      assert_match(/Too many redirects/, err)
    end
  end

  def test_fetch_failure_returns_an_error_hash
    server = FakeServer.new("/" => { body: "x" })
    url = server.url
    server.stop

    result = nil
    _out, err = capture_io { result = scanner(url).scan }

    assert_equal url, result[:url]
    assert_equal "Failed to retrieve page", result[:error]
    assert_match(/HTTP request failed/, err)
  end
end
