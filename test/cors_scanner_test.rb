# frozen_string_literal: true

require_relative "test_helper"

class CorsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Cors::Scanner.new(url, **options)
  end

  def test_flags_wildcard_origin
    routes = { "/" => { body: "<html></html>", headers: { "Access-Control-Allow-Origin" => "*" } } }

    FakeServer.serve(routes) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "cors_wildcard"
    end
  end

  def test_wildcard_with_credentials_is_high_severity
    headers = {
      "Access-Control-Allow-Origin" => "*",
      "Access-Control-Allow-Credentials" => "true"
    }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      finding = scanner(server.url).scan[:findings].find { |item| item[:type] == "cors_wildcard" }

      assert_equal "high", finding[:severity]
    end
  end

  def test_flags_reflected_origin
    headers = { "Access-Control-Allow-Origin" => Vexora::Cors::Scanner::PROBE_ORIGIN }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "cors_reflected_origin"
    end
  end

  def test_no_findings_without_cors_headers
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
