# frozen_string_literal: true

require_relative "test_helper"

class SecurityTxtScannerTest < Minitest::Test
  def scanner(target, http:, **options)
    Vexora::SecurityTxt::Scanner.new(target, http: http, **options)
  end

  def response(body)
    StubHTTP::Response.new(200, body)
  end

  def test_parses_a_valid_document
    body = <<~TXT
      Contact: mailto:security@example.com
      Contact: https://example.com/report
      Expires: 2099-01-01T00:00:00Z
      Policy: https://example.com/policy
      Preferred-Languages: en, zh
    TXT
    http = StubHTTP.new { |_request| response(body) }

    result = scanner("https://example.com", http: http).scan

    assert_equal 2, result[:contacts].size
    assert_equal "2099-01-01T00:00:00Z", result[:expires]
    assert_equal "https://example.com/policy", result[:policy]
    assert_empty result[:findings]
    assert_equal 4, result[:summary][:fields]
  end

  def test_flags_an_expired_document
    body = "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    http = StubHTTP.new { |_request| response(body) }

    result = scanner("https://example.com", http: http).scan
    finding = result[:findings].find { |entry| entry[:type] == "security_txt_expired" }

    refute_nil finding
    assert_equal "medium", finding[:severity]
  end

  def test_flags_missing_required_fields
    http = StubHTTP.new { |_request| response("Policy: https://example.com/policy\n") }

    result = scanner("https://example.com", http: http).scan
    types = result[:findings].map { |finding| finding[:type] }

    assert_includes types, "security_txt_missing_contact"
    assert_includes types, "security_txt_missing_expires"
  end

  def test_flags_an_invalid_expiry
    body = "Contact: mailto:security@example.com\nExpires: not-a-date\n"
    http = StubHTTP.new { |_request| response(body) }

    result = scanner("https://example.com", http: http).scan

    assert_includes result[:findings].map { |finding| finding[:type] }, "security_txt_invalid_expires"
  end

  def test_falls_back_to_the_legacy_path_and_flags_plain_http
    body = "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"

    FakeServer.serve("/security.txt" => { body: body }) do |server|
      result = scanner(server.url, http: Vexora::HTTP).scan

      assert_match(%r{/security\.txt\z}, result[:security_txt_url])
      assert_includes result[:findings].map { |finding| finding[:type] }, "security_txt_insecure_transport"
    end
  end

  def test_flags_a_canonical_mismatch
    body = "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n" \
           "Canonical: https://other.example/.well-known/security.txt\n"
    http = StubHTTP.new { |_request| response(body) }

    result = scanner("https://example.com", http: http).scan

    assert_includes result[:findings].map { |finding| finding[:type] }, "security_txt_canonical_mismatch"
  end

  def test_returns_an_error_when_the_document_is_absent
    http = StubHTTP.new { |_request| nil }

    result = scanner("https://example.com", http: http).scan

    assert_equal "No security.txt found", result[:error]
  end
end
