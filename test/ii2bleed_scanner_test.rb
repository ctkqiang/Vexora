# frozen_string_literal: true

require_relative "test_helper"

class Ii2bleedScannerTest < Minitest::Test
  class StubTransport
    attr_reader :requests

    def initialize(&block)
      @block = block
      @requests = []
    end

    def get(url, headers: {}, timeout: 10, proxy: nil)
      @requests << { url: url, headers: headers, timeout: timeout, proxy: proxy }
      @block.call(url, headers)
    end
  end

  def response(status: 200, headers: {}, body: "", http_version: "HTTP/2")
    normalized = headers.each_with_object({}) { |(key, value), acc| acc[key.to_s.downcase] = value }
    Vexora::Ii2bleed::Response.new(
      status: status, headers: normalized, body: body, http_version: http_version
    )
  end

  def leak_body(offset: 512, total: 1024)
    [
      "--boundary",
      "Content-Type: text/plain",
      "Content-Range: bytes #{offset}-#{offset - 2}/#{total}",
      "",
      "<configuration><system.web>",
      '<machineKey validationKey="VALIDATIONKEYVALUE" decryptionKey="DECRYPTIONKEYVALUE" ' \
        'validation="HMACSHA256" decryption="AES" />',
      '<pages validateRequest="true" enableViewStateMac="true" enableEventValidation="true" ' \
        'viewStateEncryptionMode="Always" />',
      '<compilation strict="false" targetFramework="4.8" tempDirectory="C:\\Temp ASP.NET\\" />',
      '<connectionStrings><add name="db" connectionString="Server=.;Database=Shop;User Id=sa;Password=secret" />' \
        "</connectionStrings>",
      "</system.web></configuration>",
      "--boundary--"
    ].join("\r\n")
  end

  def test_detects_wrapped_range_and_extracts_web_config_evidence
    transport = StubTransport.new do |url, headers|
      if headers["Range"]
        response(status: 206, headers: { "Content-Type" => "multipart/byteranges; boundary=boundary" },
                 body: leak_body)
      elsif url.end_with?("/WEB~1.CON")
        response(status: 404, body: "not found")
      else
        response(status: 200, headers: { "Content-Length" => "1024", "Server" => "Microsoft-IIS/10.0" },
                 body: "A" * 1024)
      end
    end

    result = Vexora::Ii2bleed::Scanner.new("https://example.com/", transport: transport, timeout: 2).scan

    assert result[:http2]
    assert result[:vulnerable]
    assert_equal "HTTP/2", result[:http_version]
    assert_equal "Microsoft-IIS/10.0", result[:server]
    assert_equal 1024, result[:content_length]
    assert_equal 1, result[:attempts]
    assert_equal "bytes 512-510/1024", result[:content_range]
    assert_equal "VALIDATIONKEYVALUE", result[:machine_key][:validation_key]
    assert_equal "DECRYPTIONKEYVALUE", result[:machine_key][:decryption_key]
    assert_equal "HMACSHA256", result[:machine_key][:validation]
    assert_equal "AES", result[:machine_key][:decryption]
    assert_equal "Always", result[:pages][:view_state_encryption_mode]
    assert_equal "4.8", result[:compilation][:target_framework]
    assert_includes result[:connection_strings], "Password=secret"

    types = result[:findings].map { |finding| finding[:type] }
    assert_includes types, "iis2bleed_memory_disclosure"
    assert_includes types, "iis2bleed_machine_key_exposed"
    assert_includes types, "iis2bleed_connection_strings_exposed"
    assert_equal(%w[T1595.002 T1552.001], result[:mitre].map { |technique| technique[:id] })

    assert_equal 4, transport.requests.size
    assert_equal "https://example.com/favicon.ico", transport.requests[0][:url]
    assert_equal "https://example.com/WEB~1.CON", transport.requests[1][:url]
    assert_equal "https://example.com/WEB~1.CON", transport.requests[2][:url]
    assert_equal "bytes=1024-,512-", transport.requests[3][:headers]["Range"]
  end

  def test_does_not_probe_ranges_without_http2
    transport = StubTransport.new do |_url, _headers|
      response(status: 200, http_version: "HTTP/1.1", headers: { "Content-Length" => "1024" }, body: "A" * 1024)
    end

    result = Vexora::Ii2bleed::Scanner.new("https://example.com", transport: transport, timeout: 2).scan

    refute result[:http2]
    refute result[:vulnerable]
    assert_includes result[:note], "did not negotiate HTTP/2"
    assert_equal 1, transport.requests.size
    assert_empty result[:findings]
  end

  def test_not_vulnerable_when_wrapped_range_marker_is_missing
    transport = StubTransport.new do |url, headers|
      if headers["Range"]
        response(status: 206, headers: { "Content-Type" => "multipart/byteranges; boundary=b" },
                 body: "--b\r\nContent-Range: bytes 512-1000/1024\r\n\r\nhello\r\n--b--")
      elsif url.end_with?("/WEB~1.CON")
        response(status: 404, body: "not found")
      else
        response(status: 200, headers: { "Content-Length" => "1024" }, body: "A" * 1024)
      end
    end

    result = Vexora::Ii2bleed::Scanner.new("https://example.com", transport: transport, timeout: 2).scan

    refute result[:vulnerable]
    assert_empty result[:findings]
    assert_includes result[:note], "No wrapped Content-Range"
  end

  def test_not_vulnerable_when_response_is_not_multipart
    transport = StubTransport.new do |_url, headers|
      if headers["Range"]
        response(status: 206, headers: { "Content-Type" => "text/plain" }, body: "plain bytes")
      else
        response(status: 200, headers: { "Content-Length" => "1024" }, body: "A" * 1024)
      end
    end

    result = Vexora::Ii2bleed::Scanner.new("https://example.com", transport: transport, timeout: 2).scan

    refute result[:vulnerable]
    assert_empty result[:findings]
    assert_includes result[:note], "not multipart/byteranges"
  end

  def test_reports_error_when_static_file_cannot_be_fetched
    transport = StubTransport.new { |_url, _headers| nil }

    result = Vexora::Ii2bleed::Scanner.new("https://example.com", transport: transport, timeout: 2).scan

    assert_includes result[:error], "Failed to retrieve static file"
    assert_empty result[:findings]
  end

  def test_curl_transport_parser_skips_proxy_connect_headers
    raw = "HTTP/1.1 200 Connection established\r\n\r\n" \
          "HTTP/2 206\r\nContent-Type: multipart/byteranges; boundary=x\r\nContent-Length: 3\r\n\r\nabc"
    parsed = Vexora::Ii2bleed::CurlTransport.parse(raw)

    assert_equal 206, parsed.status
    assert_equal "HTTP/2", parsed.http_version
    assert_equal "multipart/byteranges; boundary=x", parsed.header("content-type")
    assert_equal "abc", parsed.body
  end
end
