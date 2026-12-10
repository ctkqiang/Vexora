# frozen_string_literal: true

require_relative "test_helper"

class FaviconScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Favicon::Scanner.new(url, **options)
  end

  def test_computes_fingerprints
    FakeServer.serve("/favicon.ico" => { body: "abc" }) do |server|
      result = scanner(server.url).scan

      assert_equal server.url("/favicon.ico"), result[:favicon_url]
      assert_equal 3, result[:bytes]
      assert_equal "900150983cd24fb0d6963f7d28e17f72", result[:md5]
      assert_equal "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result[:sha256]
      assert_equal(-868_969_266, result[:mmh3])
      assert_equal(["T1596"], result[:mitre].map { |m| m[:id] })
    end
  end

  def test_murmur_hash_matches_known_vectors
    subject = scanner("example.com")

    assert_equal 0, subject.send(:murmur_hash32, "")
    assert_equal 613_153_351, subject.send(:murmur_hash32, "hello")
  end

  def test_missing_favicon_returns_an_error_hash
    FakeServer.serve("/" => { body: "home" }) do |server|
      result = scanner(server.url).scan

      assert_equal "No favicon found", result[:error]
    end
  end
end
