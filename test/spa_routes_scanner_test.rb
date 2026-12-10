# frozen_string_literal: true

require_relative "test_helper"

class SpaRoutesScannerTest < Minitest::Test
  def test_extracts_client_side_routes
    scanner = Vexora::SpaRoutes::Scanner.new("https://example.com")
    content = '{ path: "/admin/users" }, { path: "/dashboard" }'
    resources = [{ url: "https://example.com/app.js", content: content }]

    result = scanner.send(:analyze, nil, resources)
    routes = result[:findings].map { |finding| finding[:route] }

    assert_includes routes, "/admin/users"
    assert_includes routes, "/dashboard"
    assert result[:findings].find { |finding| finding[:route] == "/admin/users" }[:interesting]
  end

  def test_marks_ordinary_routes_as_uninteresting
    scanner = Vexora::SpaRoutes::Scanner.new("https://example.com")
    resources = [{ url: "https://example.com/app.js", content: 'path: "/products"' }]

    finding = scanner.send(:analyze, nil, resources)[:findings].first

    refute finding[:interesting]
  end
end
