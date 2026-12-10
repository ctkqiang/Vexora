# frozen_string_literal: true

require_relative "test_helper"

class CookiesScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Cookies::Scanner.new(url, **options)
  end

  def test_flags_a_cookie_without_attributes
    routes = { "/" => { body: "<html></html>", headers: { "Set-Cookie" => "session=abc123" } } }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      finding = result[:findings].first

      assert_equal 1, result[:cookies]
      assert_equal "insecure_cookie", finding[:type]
      assert_equal "session", finding[:cookie]
      assert_includes finding[:issues], "Missing HttpOnly flag"
      assert_includes finding[:issues], "Missing SameSite attribute"
      assert_equal(["T1539"], finding[:mitre].map { |m| m[:id] })
    end
  end

  def test_a_fully_flagged_cookie_is_not_reported
    value = "session=abc123; Secure; HttpOnly; SameSite=Lax; Domain=example.com"

    FakeServer.serve("/" => { body: "", headers: { "Set-Cookie" => value } }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end

  def test_missing_secure_is_reported_over_https
    subject = scanner("https://example.com")
    issues = subject.send(:cookie_issues, { "httponly" => nil, "samesite" => "lax" }, true)

    assert_includes issues, "Missing Secure flag"
  end

  def test_samesite_none_without_secure_is_reported
    subject = scanner("https://example.com")
    issues = subject.send(:cookie_issues, { "httponly" => nil, "samesite" => "None" }, true)

    assert_includes issues, "SameSite=None without Secure"
  end

  def test_broad_domain_is_reported
    subject = scanner("example.com")

    assert subject.send(:broad_domain?, "com")
    refute subject.send(:broad_domain?, "example.com")
  end
end
