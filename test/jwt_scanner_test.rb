# frozen_string_literal: true

require "base64"
require "json"

require_relative "test_helper"

class JwtScannerTest < Minitest::Test
  def segment(hash)
    Base64.urlsafe_encode64(JSON.generate(hash), padding: false)
  end

  def token(header, payload, signature = "")
    "#{segment(header)}.#{segment(payload)}.#{signature}"
  end

  def scan(content)
    scanner = Vexora::Jwt::Scanner.new("https://example.com")
    scanner.send(:analyze, nil, [{ url: "https://example.com/app.js", content: content }])
  end

  def test_decodes_a_token_and_redacts_sensitive_claims
    value = token({ "alg" => "HS256" }, { "sub" => "user@example.com", "role" => "admin" })

    result = scan("const t = \"#{value}\";")
    finding = result[:findings].first

    assert_equal 1, result[:tokens]
    assert_equal "HS256", finding[:algorithm]
    assert_equal "[redacted]", finding[:claims]["sub"]
    assert_equal "admin", finding[:claims]["role"]
    assert_equal "[redacted]", finding[:signature]
  end

  def test_flags_unsigned_tokens
    value = token({ "alg" => "none" }, { "sub" => "user" })

    finding = scan("t = '#{value}'")[:findings].first

    assert_includes finding[:issues], "alg is 'none' (unsigned token)"
    assert_equal "medium", finding[:severity]
  end
end
