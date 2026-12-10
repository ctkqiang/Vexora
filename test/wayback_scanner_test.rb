# frozen_string_literal: true

require_relative "test_helper"

class WaybackScannerTest < Minitest::Test
  FakeHttp = Struct.new(:body) do
    def fetch_text(_url, **_options)
      body
    end
  end

  def scanner(domain, body:, limit: 200)
    Vexora::Wayback::Scanner.new(domain, http: FakeHttp.new(body), limit: limit)
  end

  def test_extracts_original_urls_from_cdx_rows
    body = JSON.generate(
      [
        ["urlkey", "timestamp", "original"],
        ["com,example)/", "20200101", "https://example.com/"],
        ["com,example)/a", "20200202", "https://example.com/a"]
      ]
    )

    result = scanner("example.com", body: body).scan

    assert_equal ["https://example.com/", "https://example.com/a"], result[:urls]
    assert_equal(["T1593", "T1596"], result[:mitre].map { |m| m[:id] })
  end

  def test_empty_and_invalid_responses_are_tolerated
    assert_equal [], scanner("example.com", body: "[]").scan[:urls]
    assert_equal [], scanner("example.com", body: "nope").scan[:urls]
  end

  def test_query_failure_returns_an_error_hash
    assert_equal "Failed to query the Wayback Machine", scanner("example.com", body: nil).scan[:error]
  end
end
