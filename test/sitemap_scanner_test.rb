# frozen_string_literal: true

require_relative "test_helper"

class SitemapScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Sitemap::Scanner.new(url, **options)
  end

  def test_follows_robots_declarations_and_sitemap_indexes
    routes = {
      "/robots.txt" => { body: "User-agent: *\nSitemap: /sitemap_index.xml\n" },
      "/sitemap_index.xml" => {
        body: "<sitemapindex><sitemap><loc>/sitemap-pages.xml</loc></sitemap></sitemapindex>"
      },
      "/sitemap-pages.xml" => {
        body: "<urlset>" \
              "<url><loc>/</loc></url>" \
              "<url><loc>/admin/panel</loc></url>" \
              "<url><loc>/api/internal/users</loc></url>" \
              "</urlset>"
      }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_equal 2, result[:summary][:sitemaps]
      assert_equal 3, result[:summary][:urls]
      assert_equal 2, result[:summary][:interesting]
      assert_includes result[:urls], server.url("/admin/panel")
      assert(types.all? { |type| type == "interesting_sitemap_url" })
    end
  end

  def test_uses_the_default_sitemap_when_robots_is_absent
    routes = {
      "/sitemap.xml" => {
        body: "<urlset><url><loc>/search?q=a&amp;b=c</loc></url></urlset>"
      }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:summary][:sitemaps]
      assert_equal [server.url("/search?q=a&b=c")], result[:urls]
      assert_empty result[:findings]
    end
  end

  def test_caps_the_number_of_urls
    urls = (1..10).map { |index| "<url><loc>/page-#{index}</loc></url>" }.join

    FakeServer.serve("/sitemap.xml" => { body: "<urlset>#{urls}</urlset>" }) do |server|
      result = scanner(server.url, max_urls: 3).scan

      assert_equal 3, result[:urls].size
      assert_equal 3, result[:summary][:urls]
    end
  end

  def test_returns_an_error_when_no_sitemap_is_found
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = nil
      _out, err = capture_io { result = scanner(server.url).scan }

      assert_equal "No sitemap found", result[:error]
      assert_match(/HTTP request error 404/, err)
    end
  end
end
