# frozen_string_literal: true

require "json"

require_relative "test_helper"

class CensysScannerTest < Minitest::Test
  def test_lists_exposed_services
    body = JSON.generate(
      "result" => {
        "services" => [
          { "port" => 443, "service_name" => "HTTPS", "transport_protocol" => "TCP" }
        ]
      }
    )
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, body) }

    result = Vexora::Censys::Scanner.new("1.2.3.4", http: http, api_id: "id", api_secret: "secret").scan

    assert_equal [{ port: 443, service: "HTTPS", transport: "TCP" }], result[:services]
  end

  def test_requires_credentials
    result = Vexora::Censys::Scanner.new("1.2.3.4", http: StubHTTP.new { |_r| nil }).scan

    assert_match(/credentials required/, result[:error])
  end
end
