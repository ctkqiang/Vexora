# frozen_string_literal: true

require_relative "test_helper"

class TlsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Tls::Scanner.new(url, **options)
  end

  def test_defaults_to_port_443_for_https
    subject = scanner("example.com")

    assert_equal "example.com", subject.instance_variable_get(:@host)
    assert_equal 443, subject.instance_variable_get(:@port)
  end

  def test_defaults_to_port_80_for_plain_http
    assert_equal 80, scanner("http://example.com").instance_variable_get(:@port)
  end

  def test_port_override_is_respected
    assert_equal 8443, scanner("example.com", port: 8443).instance_variable_get(:@port)
  end

  def test_connection_failure_returns_an_error_hash
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close

    result = nil
    _out, err = capture_io do
      result = scanner("127.0.0.1", port: port, timeout: 1).scan
    end

    assert_equal "TLS handshake failed for 127.0.0.1:#{port}", result[:error]
    assert_match(/TLS connection failed/, err)
  end
end
