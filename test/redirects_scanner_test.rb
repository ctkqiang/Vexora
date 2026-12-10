# frozen_string_literal: true

require_relative "test_helper"

class RedirectsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Redirects::Scanner.new(url, **options)
  end

  def test_follows_the_redirect_chain
    routes = {
      "/" => { status: 302, body: "", headers: { "Location" => "/next" } },
      "/next" => { body: "<html></html>" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:hops]
      assert_equal 2, result[:chain].size
      assert_equal server.url("/next"), result[:final_url]
    end
  end

  def test_flags_plain_http_hop
    routes = {
      "/" => { status: 302, body: "", headers: { "Location" => "/next" } },
      "/next" => { body: "<html></html>" }
    }

    FakeServer.serve(routes) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "http_hop"
    end
  end
end
