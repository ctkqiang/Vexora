# frozen_string_literal: true

require "json"

require_relative "test_helper"

class JwtScannerTest < Minitest::Test
  def segment(hash)
    [JSON.generate(hash)].pack("m0").tr("+/", "-_").delete("=")
  end

  def token(header, payload, signature = "")
    "#{segment(header)}.#{segment(payload)}.#{signature}"
  end

  def scan(content, redact: false)
    scanner = Vexora::Jwt::Scanner.new("https://example.com", redact: redact)
    scanner.send(:analyze, nil, [{ url: "https://example.com/app.js", content: content }])
  end

  def test_decodes_a_token_with_raw_claims_and_signature_by_default
    value = token({ "alg" => "HS256" }, { "sub" => "user@example.com", "role" => "admin" }, "signature123")

    result = scan("const t = \"#{value}\";")
    finding = result[:findings].first

    assert_equal 1, result[:tokens]
    assert_equal "HS256", finding[:algorithm]
    assert_equal "user@example.com", finding[:claims]["sub"]
    assert_equal "admin", finding[:claims]["role"]
    assert_equal "signature123", finding[:signature]
  end

  def test_redacts_sensitive_claims_and_signature_when_requested
    value = token({ "alg" => "HS256" }, { "sub" => "user@example.com", "role" => "admin" }, "signature123")

    finding = scan("const t = \"#{value}\";", redact: true)[:findings].first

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
