# frozen_string_literal: true

require_relative "test_helper"

class TechFingerprintScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::TechFingerprint::Scanner.new(url, **options)
  end

  def test_detects_server_and_framework_headers
    headers = { "Server" => "nginx/1.25.3", "X-Powered-By" => "PHP/8.2.0" }

    FakeServer.serve("/" => { body: "<html></html>", headers: headers }) do |server|
      result = scanner(server.url).scan
      labels = result[:findings].map { |finding| finding[:label] }

      assert_includes labels, "Server"
      assert_includes labels, "X-Powered-By"
      assert_equal(["T1592.002"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_detects_client_side_libraries_from_markup
    body = <<~HTML
      <html>
        <head><meta name="generator" content="WordPress 6.4"></head>
        <body>
          <div data-reactroot></div>
          <link rel="stylesheet" href="/wp-content/themes/x/style.css">
          <script src="/js/jquery-3.7.1.min.js"></script>
        </body>
      </html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      labels = scanner(server.url).scan[:findings].map { |finding| finding[:label] }

      assert_includes labels, "WordPress"
      assert_includes labels, "React"
      assert_includes labels, "jQuery"
      assert_includes labels, "Generator meta"
    end
  end

  def test_no_technologies_detected
    FakeServer.serve("/" => { body: "<html><body>plain</body></html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
