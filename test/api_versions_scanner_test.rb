# frozen_string_literal: true

require_relative "test_helper"

class ApiVersionsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::ApiVersions::Scanner.new(url, **options)
  end

  def test_reports_reachable_api_roots
    routes = {
      "/api" => { status: 401, body: "unauthorized" },
      "/api/v2" => { body: "{}" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      paths = result[:findings].map { |finding| finding[:path] }

      assert_includes paths, "/api"
      assert_includes paths, "/api/v2"
      assert_equal "api_version_root", result[:findings].first[:type]
    end
  end

  def test_no_api_roots_when_nothing_responds
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
