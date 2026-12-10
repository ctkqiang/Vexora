# frozen_string_literal: true

require_relative "test_helper"

class CspScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Csp::Scanner.new(url, **options)
  end

  def test_flags_missing_policy
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_equal ["missing_csp"], types
    end
  end

  def test_flags_unsafe_values_and_missing_directives
    headers = { "Content-Security-Policy" => "default-src 'self' 'unsafe-inline'; script-src *" }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "csp_unsafe"
      assert_includes types, "csp_wildcard"
      assert_includes types, "csp_missing_object_src"
      assert_includes types, "csp_missing_base_uri"
      assert_includes types, "csp_missing_frame_ancestors"
    end
  end

  def test_flags_report_only_policy
    headers = {
      "Content-Security-Policy" =>
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      "Content-Security-Policy-Report-Only" => "default-src 'self'"
    }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert result[:report_only]
      assert_equal ["csp_report_only"], types
    end
  end
end
