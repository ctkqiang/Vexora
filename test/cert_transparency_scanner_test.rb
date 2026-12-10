# frozen_string_literal: true

require "json"

require_relative "test_helper"

class CertTransparencyScannerTest < Minitest::Test
  ENTRIES = [
    {
      "issuer_name" => "CN=Let's Encrypt",
      "not_before" => "2024-01-01",
      "not_after" => "2024-04-01",
      "name_value" => "a.example.com\nb.example.com"
    },
    {
      "issuer_name" => "CN=Let's Encrypt",
      "not_before" => "2023-01-01",
      "not_after" => "2023-04-01",
      "name_value" => "example.com"
    }
  ].freeze

  def test_summarises_issuers_validity_and_names
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, JSON.generate(ENTRIES)) }

    result = Vexora::CertTransparency::Scanner.new("example.com", http: http).scan

    assert_equal 2, result[:certificates]
    assert_equal({ "CN=Let's Encrypt" => 2 }, result[:issuers])
    assert_equal "2023-01-01", result[:earliest]
    assert_equal "2024-04-01", result[:latest]
    assert_equal ["a.example.com", "b.example.com", "example.com"], result[:names]
  end

  def test_query_failure_is_reported
    http = StubHTTP.new { |_request| nil }

    result = Vexora::CertTransparency::Scanner.new("example.com", http: http).scan

    assert_equal "Failed to query certificate transparency logs", result[:error]
  end
end
