# frozen_string_literal: true

require_relative "test_helper"

class SourceMapsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::SourceMaps::Scanner.new(url, **options)
  end

  def test_reports_publicly_fetchable_source_maps
    routes = {
      "/" => { body: "<html><script src=\"/app.js\"></script></html>" },
      "/app.js" => { body: "var x = 1;\n//# sourceMappingURL=app.js.map" },
      "/app.js.map" => { body: '{"version":3,"sources":["app.ts"]}' }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:referenced_maps]
      assert_equal 1, result[:exposed_maps]
      finding = result[:findings].first
      assert_equal "exposed_source_map", finding[:type]
      assert_equal server.url("/app.js.map"), finding[:map_url]
      assert_equal(%w[T1592.002 T1213], finding[:mitre].map { |m| m[:id] })
    end
  end

  def test_missing_source_maps_are_not_reported
    routes = {
      "/" => { body: "<html><script src=\"/app.js\"></script></html>" },
      "/app.js" => { body: "var x = 1;\n//# sourceMappingURL=missing.map" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:referenced_maps]
      assert_empty result[:findings]
    end
  end
end
