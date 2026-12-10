# frozen_string_literal: true

require_relative "test_helper"

class ApiDocsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::ApiDocs::Scanner.new(url, **options)
  end

  def test_discovers_exposed_api_documentation
    routes = {
      "/" => { body: "<html>home</html>" },
      "/swagger.json" => { body: '{"openapi":"3.0.0"}' },
      "/graphql" => { body: '{"data":{"__schema":{"queryType":{"name":"Query"}}}}' }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      by_path = result[:findings].to_h { |finding| [finding[:path], finding] }

      assert_equal "swagger_spec", by_path["/swagger.json"][:type]
      assert_nil by_path["/swagger.json"][:introspection]
      assert_equal "graphql", by_path["/graphql"][:type]
      assert by_path["/graphql"][:introspection]
      assert_equal(%w[T1596 T1213], by_path["/graphql"][:mitre].map { |m| m[:id] })
    end
  end

  def test_no_api_docs
    FakeServer.serve("/" => { body: "<html>home</html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
