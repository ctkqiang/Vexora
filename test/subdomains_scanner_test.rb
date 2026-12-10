# frozen_string_literal: true

require_relative "test_helper"

class SubdomainsScannerTest < Minitest::Test
  FakeHttp = Struct.new(:body) do
    def fetch_text(_url, **_options)
      body
    end
  end

  def scanner(domain, body:, limit: 200)
    ReconTool::Subdomains::Scanner.new(domain, http: FakeHttp.new(body), limit: limit)
  end

  def test_parses_and_sorts_certificate_transparency_names
    body = JSON.generate(
      [
        { "name_value" => "www.example.com" },
        { "name_value" => "api.example.com\n*.example.com" },
        { "name_value" => "WWW.example.com" }
      ]
    )

    result = scanner("example.com", body: body).scan

    assert_equal %w[*.example.com api.example.com www.example.com], result[:subdomains]
    assert_equal 3, result[:count]
    assert_equal(["T1596.001"], result[:mitre].map { |m| m[:id] })
  end

  def test_limit_caps_the_results
    body = JSON.generate((1..10).map { |index| { "name_value" => "host#{index}.example.com" } })

    result = scanner("example.com", body: body, limit: 3).scan

    assert_equal 10, result[:count]
    assert_equal 3, result[:subdomains].size
  end

  def test_query_failure_returns_an_error_hash
    result = scanner("example.com", body: nil).scan

    assert_equal "Failed to query certificate transparency logs", result[:error]
  end

  def test_invalid_json_is_tolerated
    assert_equal [], scanner("example.com", body: "not json").scan[:subdomains]
  end
end
