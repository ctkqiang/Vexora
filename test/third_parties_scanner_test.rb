# frozen_string_literal: true

require_relative "test_helper"

class ThirdPartiesScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::ThirdParties::Scanner.new(url, **options)
  end

  def test_groups_external_domains
    body = <<~HTML
      <html>
        <script src="https://cdn.jsdelivr.net/npm/lib.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/other.js"></script>
        <img src="https://fonts.gstatic.com/x.woff2">
        <script src="/local.js"></script>
      </html>
    HTML

    FakeServer.serve("/" => { body: body }, "/local.js" => { body: "var x = 1;" }) do |server|
      result = scanner(server.url).scan
      domains = result[:findings].map { |finding| finding[:domain] }

      assert_includes domains, "cdn.jsdelivr.net"
      assert_includes domains, "fonts.gstatic.com"
      refute_includes domains, "127.0.0.1"
      jsdelivr = result[:findings].find { |finding| finding[:domain] == "cdn.jsdelivr.net" }
      assert_equal 2, jsdelivr[:occurrences]
      assert_equal(["T1592.002"], jsdelivr[:mitre].map { |m| m[:id] })
    end
  end

  def test_no_third_parties
    routes = {
      "/" => { body: "<html><script src=\"/a.js\"></script></html>" },
      "/a.js" => { body: "var x = 1;" }
    }

    FakeServer.serve(routes) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
