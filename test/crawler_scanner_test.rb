# frozen_string_literal: true

require_relative "test_helper"

class CrawlerScannerTest < Minitest::Test
  def test_crawls_same_origin_links_within_the_depth_cap
    routes = {
      "/" => { body: '<a href="/about">a</a><a href="/contact">c</a>' },
      "/about" => { body: '<a href="/">home</a>' },
      "/contact" => { body: "<html></html>" }
    }

    FakeServer.serve(routes) do |server|
      result = Vexora::Crawler::Scanner.new(server.url, max_depth: 1).scan

      assert_equal 3, result[:pages_crawled]
      assert_equal 3, result[:links]
    end
  end

  def test_ignores_external_and_asset_links
    routes = {
      "/" => { body: '<a href="https://external.example/x">e</a>' \
                     '<a href="/logo.png">p</a><a href="/real">r</a>' },
      "/real" => { body: "<html></html>" }
    }

    FakeServer.serve(routes) do |server|
      result = Vexora::Crawler::Scanner.new(server.url, max_depth: 1).scan
      urls = result[:findings].map { |finding| finding[:url] }

      assert_includes urls, server.url("/real")
      assert_equal 2, result[:pages_crawled]
    end
  end
end
