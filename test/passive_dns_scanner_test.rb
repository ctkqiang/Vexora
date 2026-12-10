# frozen_string_literal: true

require_relative "test_helper"

class PassiveDnsScannerTest < Minitest::Test
  def test_lists_hostnames
    body = "a.example.com,1.2.3.4\nb.example.com,5.6.7.8\n"
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, body) }

    result = Vexora::PassiveDns::Scanner.new("example.com", http: http).scan

    assert_equal 2, result[:count]
    assert_equal ["a.example.com", "b.example.com"], result[:hosts]
  end

  def test_error_body_is_reported
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, "error no records found") }

    result = Vexora::PassiveDns::Scanner.new("example.com", http: http).scan

    assert_equal "error no records found", result[:error]
  end
end
