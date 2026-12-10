# frozen_string_literal: true

require_relative "test_helper"

class SriScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Sri::Scanner.new(url, **options)
  end

  def test_flags_cross_origin_assets_without_integrity
    body = <<~HTML
      <html>
        <script src="https://cdn.example.net/lib.js"></script>
        <link rel="stylesheet" href="https://cdn.example.net/site.css">
        <script src="/local.js"></script>
        <script src="https://cdn.example.net/safe.js"
                integrity="sha384-abc"></script>
      </html>
    HTML

    FakeServer.serve("/" => { body: body }, "/local.js" => { body: "var x = 1;" }) do |server|
      findings = scanner(server.url).scan[:findings]
      resources = findings.map { |finding| finding[:resource] }

      assert_includes resources, "https://cdn.example.net/lib.js"
      assert_includes resources, "https://cdn.example.net/site.css"
      refute_includes resources, "https://cdn.example.net/safe.js"
      refute_includes resources, "/local.js"
      assert_equal(["T1195.002"], findings.first[:mitre].map { |m| m[:id] })
    end
  end

  def test_same_origin_assets_are_ignored
    body = '<html><script src="/app.js"></script></html>'

    FakeServer.serve("/" => { body: body }, "/app.js" => { body: "var x = 1;" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
