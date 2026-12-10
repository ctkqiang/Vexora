# frozen_string_literal: true

require "json"

require_relative "test_helper"

class KnownVulnsScannerTest < Minitest::Test
  NVD_RESPONSE = JSON.generate(
    "vulnerabilities" => [
      {
        "cve" => {
          "id" => "CVE-2024-0001",
          "descriptions" => [{ "lang" => "en", "value" => "A cross-site scripting issue." }],
          "metrics" => { "cvssMetricV31" => [{ "baseSeverity" => "HIGH" }] }
        }
      }
    ]
  ).freeze

  def test_correlates_fingerprints_with_cves
    routes = { "/" => { body: '<meta name="generator" content="WordPress 6.4.1">' } }

    FakeServer.serve(routes) do |server|
      http = StubHTTP.new { |_request| StubHTTP::Response.new(200, NVD_RESPONSE) }
      result = Vexora::KnownVulns::Scanner.new(server.url, http: http).scan

      assert_equal 1, result[:cve_count]
      finding = result[:findings].first
      assert_equal "CVE-2024-0001", finding[:cve]
      assert_equal "HIGH", finding[:severity]
      assert_equal "Generator meta 6.4.1", finding[:product]
    end
  end

  def test_no_versions_means_no_cve_queries
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      http = StubHTTP.new { |_request| raise "should not be called" }
      result = Vexora::KnownVulns::Scanner.new(server.url, http: http).scan

      assert_equal 0, result[:cve_count]
      assert_empty result[:products]
    end
  end
end
