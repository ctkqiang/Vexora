# frozen_string_literal: true

require_relative "test_helper"

class EndpointsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Endpoints::Scanner.new(url, **options)
  end

  def test_harvests_api_paths_and_fetch_calls
    body = <<~JS
      <html><script>
        const users = "/api/v1/users";
        fetch("/graphql", { method: "POST" });
        const logo = "/img/logo.png";
        const remote = "https://api.example.net/rest/items";
      </script></html>
    JS

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      values = result[:findings].map { |finding| finding[:value] }

      assert_includes values, "/api/v1/users"
      assert_includes values, "/graphql"
      assert_includes values, "https://api.example.net/rest/items"
      refute_includes values, "/img/logo.png"
      assert_equal(["T1596"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_marks_external_endpoints
    body = '<html><script>const x = "https://api.other.net/api/thing";</script></html>'

    FakeServer.serve("/" => { body: body }) do |server|
      finding = scanner(server.url).scan[:findings].first

      assert_equal "external", finding[:scope]
    end
  end

  def test_deduplicates_endpoints
    body = '<html><script>const a = "/api/x"; const b = "/api/x";</script></html>'

    FakeServer.serve("/" => { body: body }) do |server|
      assert_equal 1, scanner(server.url).scan[:findings].size
    end
  end
end
