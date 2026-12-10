# frozen_string_literal: true

require_relative "test_helper"

class WafCdnScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::WafCdn::Scanner.new(url, **options)
  end

  def test_detects_cloudflare_from_headers
    headers = { "cf-ray" => "7f8a9b0c1d2e3f4a-LHR", "Server" => "cloudflare" }

    FakeServer.serve("/" => { body: "", headers: headers }) do |server|
      result = scanner(server.url).scan
      vendors = result[:findings].map { |finding| finding[:vendor] }

      assert result[:detected]
      assert_includes vendors, "Cloudflare"
      assert_equal(["T1592.002", "T1596.004"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_detects_waf_from_cookie_names
    headers = { "Set-Cookie" => "incap_ses_123_456=abc; path=/" }

    FakeServer.serve("/" => { body: "", headers: headers }) do |server|
      vendors = scanner(server.url).scan[:findings].map { |finding| finding[:vendor] }

      assert_includes vendors, "Imperva"
    end
  end

  def test_no_layers_detected
    FakeServer.serve("/" => { body: "", headers: { "Server" => "Example" } }) do |server|
      result = scanner(server.url).scan

      refute result[:detected]
      assert_empty result[:findings]
    end
  end
end
