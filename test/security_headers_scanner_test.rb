# frozen_string_literal: true

require_relative "test_helper"

class SecurityHeadersScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::SecurityHeaders::Scanner.new(url, **options)
  end

  def test_flags_missing_headers
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_equal 200, result[:status_code]
      assert_includes types, "hsts"
      assert_includes types, "csp"
      assert_includes types, "x_frame_options"
      assert_equal 8, result[:summary][:total]
      assert_equal({ "medium" => 2, "low" => 6 }, result[:summary][:by_severity])
    end
  end

  def test_present_headers_are_not_flagged
    headers = {
      "strict-transport-security" => "max-age=63072000; includeSubDomains",
      "content-security-policy" => "default-src 'self'",
      "x-content-type-options" => "nosniff",
      "x-frame-options" => "DENY",
      "referrer-policy" => "no-referrer",
      "permissions-policy" => "geolocation=()",
      "cross-origin-opener-policy" => "same-origin",
      "cross-origin-embedder-policy" => "require-corp"
    }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      result = scanner(server.url).scan

      assert_empty result[:findings]
      assert_equal 0, result[:summary][:total]
    end
  end

  def test_flags_weak_values
    headers = {
      "strict-transport-security" => "max-age=3600",
      "content-security-policy" => "default-src 'self' 'unsafe-inline'",
      "x-frame-options" => "ALLOWALL"
    }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "hsts_weak"
      assert_includes types, "csp_weak"
      assert_includes types, "x_frame_options_weak"
    end
  end

  def test_findings_carry_mitre_techniques
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      finding = scanner(server.url).scan[:findings].first

      assert_equal(["T1592.002"], finding[:mitre].map { |m| m[:id] })
    end
  end
end
