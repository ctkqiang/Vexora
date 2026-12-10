# frozen_string_literal: true

require_relative "test_helper"

class CacheHeadersScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::CacheHeaders::Scanner.new(url, **options)
  end

  def test_flags_missing_cache_control
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "missing_cache_control"
    end
  end

  def test_flags_public_cache_with_cookies
    headers = { "Cache-Control" => "public, max-age=60", "Set-Cookie" => "session=abc" }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "public_cache_with_cookies"
      refute_includes types, "missing_cache_control"
    end
  end

  def test_private_cache_is_not_flagged
    headers = { "Cache-Control" => "private, no-store" }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
