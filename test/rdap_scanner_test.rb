# frozen_string_literal: true

require "json"

require_relative "test_helper"

class RdapScannerTest < Minitest::Test
  NOW = Time.utc(2026, 1, 1)

  def scanner(target, http:, **options)
    Vexora::Rdap::Scanner.new(target, http: http, now: NOW, **options)
  end

  def domain_body(expiration: "2099-08-13T04:00:00Z", statuses: ["client transfer prohibited"])
    JSON.generate(
      "ldhName" => "EXAMPLE.COM",
      "handle" => "2336799_DOMAIN_COM-VRSN",
      "status" => statuses,
      "events" => [
        { "eventAction" => "registration", "eventDate" => "1995-08-14T04:00:00Z" },
        { "eventAction" => "expiration", "eventDate" => expiration }
      ],
      "entities" => [
        {
          "roles" => ["registrar"],
          "vcardArray" => [
            "vcard",
            [
              ["version", {}, "text", "4.0"],
              ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]
            ]
          ]
        }
      ],
      "nameservers" => [{ "ldhName" => "A.IANA-SERVERS.NET" }]
    )
  end

  def test_describes_a_domain_registration
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, domain_body) }

    result = scanner("example.com", http: http).scan

    assert_equal "domain", result[:type]
    assert_equal "EXAMPLE.COM", result[:domain]
    assert_equal "RESERVED-Internet Assigned Numbers Authority", result[:registrar]
    assert_equal ["A.IANA-SERVERS.NET"], result[:nameservers]
    assert_equal "2099-08-13T04:00:00Z", result[:expires_at]
    assert_empty result[:findings]
  end

  def test_flags_a_domain_expiring_soon
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, domain_body(expiration: "2026-01-15T00:00:00Z")) }

    result = scanner("example.com", http: http).scan
    finding = result[:findings].find { |entry| entry[:type] == "domain_expiring_soon" }

    refute_nil finding
    assert_equal "medium", finding[:severity]
  end

  def test_flags_an_expired_domain_on_hold
    body = domain_body(expiration: "2020-01-01T00:00:00Z", statuses: ["client hold"])
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, body) }

    result = scanner("example.com", http: http).scan
    types = result[:findings].map { |finding| finding[:type] }

    assert_includes types, "domain_expired"
    assert_includes types, "domain_on_hold"
  end

  def test_describes_an_ip_network
    body = JSON.generate(
      "name" => "APNIC-LABS",
      "handle" => "NET-1-1-0-0-1",
      "startAddress" => "1.1.0.0",
      "endAddress" => "1.1.0.255",
      "country" => "AU",
      "ipVersion" => "v4",
      "status" => ["active"],
      "entities" => [
        {
          "roles" => ["registrant"],
          "vcardArray" => ["vcard", [["fn", {}, "text", "APNIC Research"]]]
        }
      ]
    )
    requests = []
    http = StubHTTP.new do |request|
      requests << request[:url]
      StubHTTP::Response.new(200, body)
    end

    result = scanner("1.1.1.1", http: http).scan

    assert_equal "ip", result[:type]
    assert_equal "APNIC-LABS", result[:network]
    assert_equal "1.1.0.0", result[:start_address]
    assert_equal "APNIC Research", result[:organization]
    assert_match(%r{/ip/1\.1\.1\.1\z}, requests.first)
  end

  def test_extracts_the_host_from_a_url
    requests = []
    http = StubHTTP.new do |request|
      requests << request[:url]
      StubHTTP::Response.new(200, domain_body)
    end

    scanner("https://example.com/some/path", http: http).scan

    assert_match(%r{/domain/example\.com\z}, requests.first)
  end

  def test_reports_an_invalid_response
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, "not json") }

    result = scanner("example.com", http: http).scan

    assert_equal "Invalid RDAP response", result[:error]
  end

  def test_reports_an_http_error
    http = StubHTTP.new { |_request| StubHTTP::Response.new(404, "") }

    result = scanner("example.com", http: http).scan

    assert_equal "RDAP returned HTTP 404", result[:error]
  end

  def test_reports_a_transport_failure
    http = StubHTTP.new { |_request| nil }

    result = scanner("example.com", http: http).scan

    assert_equal "Failed to query RDAP", result[:error]
  end

  def test_rejects_an_empty_target
    result = scanner("", http: StubHTTP.new { |_request| nil }).scan

    assert_equal "Could not parse target", result[:error]
  end
end
