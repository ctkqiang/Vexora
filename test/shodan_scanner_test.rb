# frozen_string_literal: true

require "json"

require_relative "test_helper"

class ShodanScannerTest < Minitest::Test
  def test_reports_ports_and_known_cves
    body = JSON.generate(
      "ports" => [80, 443],
      "hostnames" => ["example.com"],
      "org" => "Acme",
      "isp" => "Acme ISP",
      "os" => nil,
      "vulns" => ["CVE-2021-1234"]
    )
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, body) }

    result = Vexora::Shodan::Scanner.new("1.2.3.4", http: http, api_key: "key").scan

    assert_equal "1.2.3.4", result[:ip]
    assert_equal [80, 443], result[:ports]
    assert_equal "CVE-2021-1234", result[:findings].first[:cve]
    assert_equal "high", result[:findings].first[:severity]
  end

  def test_requires_an_api_key
    result = Vexora::Shodan::Scanner.new("1.2.3.4", http: StubHTTP.new { |_r| nil }, api_key: nil).scan

    assert_match(/API key required/, result[:error])
  end
end
