# frozen_string_literal: true

require "json"

require_relative "test_helper"

class GraphqlSchemaScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::GraphqlSchema::Scanner.new(url, **options)
  end

  def test_dumps_the_schema_when_introspection_is_enabled
    body = JSON.generate(
      "data" => {
        "__schema" => {
          "queryType" => { "name" => "Query" },
          "mutationType" => { "name" => "Mutation" },
          "types" => [{ "name" => "User" }, { "name" => "Post" }]
        }
      }
    )

    FakeServer.serve("/graphql" => { body: body }) do |server|
      result = scanner(server.url).scan
      finding = result[:findings].first

      assert_equal "graphql_endpoint", finding[:type]
      assert finding[:introspection]
      assert_equal "Query", finding[:query_type]
      assert_equal 2, finding[:type_count]
      assert_equal "medium", finding[:severity]
    end
  end

  def test_disabled_introspection_is_reported_as_low
    FakeServer.serve("/graphql" => { body: JSON.generate("errors" => []) }) do |server|
      finding = scanner(server.url).scan[:findings].first

      refute finding[:introspection]
      assert_equal "low", finding[:severity]
    end
  end
end
