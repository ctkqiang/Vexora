# frozen_string_literal: true

require_relative "test_helper"

class RobotsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Robots::Scanner.new(url, **options)
  end

  def test_parses_disallow_and_sitemap_entries
    body = <<~ROBOTS
      User-agent: *
      Disallow: /admin
      Disallow: /public
      Allow: /public/home
      Sitemap: https://example.com/sitemap.xml
    ROBOTS

    FakeServer.serve("/robots.txt" => { body: body }) do |server|
      result = scanner(server.url).scan
      paths = result[:findings].map { |finding| finding[:path] }

      assert_equal %w[/admin /public], result[:disallow]
      assert_equal %w[/public/home], result[:allow]
      assert_includes result[:sitemaps], "https://example.com/sitemap.xml"
      assert_equal ["/admin"], paths
    end
  end

  def test_missing_robots_txt_is_reported_as_an_error
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan

      assert_equal "No robots.txt found", result[:error]
    end
  end
end
