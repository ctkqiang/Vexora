# frozen_string_literal: true

require "json"

require_relative "test_helper"

class SwaggerScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Swagger::Scanner.new(url, **options)
  end

  def test_parses_an_openapi_document
    spec = JSON.generate(
      "openapi" => "3.0.0",
      "info" => { "title" => "Demo API", "version" => "1.2.3" },
      "paths" => { "/users" => {}, "/admin" => {} },
      "components" => { "securitySchemes" => { "bearerAuth" => {} } }
    )

    FakeServer.serve("/openapi.json" => { body: spec }) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:specs]
      finding = result[:findings].first
      assert_equal "Demo API", finding[:title]
      assert_equal "1.2.3", finding[:version]
      assert_equal ["/users", "/admin"], finding[:endpoints]
      assert_equal ["bearerAuth"], finding[:security_schemes]
      assert_equal "medium", finding[:severity]
    end
  end

  def test_a_swagger_ui_page_is_reported_without_a_spec
    FakeServer.serve("/swagger-ui.html" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan

      assert_equal 0, result[:specs]
      assert_equal 1, result[:findings].size
      refute result[:findings].first[:spec]
    end
  end
end
