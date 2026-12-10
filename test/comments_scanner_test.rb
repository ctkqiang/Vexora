# frozen_string_literal: true

require_relative "test_helper"

class CommentsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Comments::Scanner.new(url, **options)
  end

  def test_surfaces_interesting_comments
    body = <<~HTML
      <html>
      <!-- TODO: remove the debug flag before launch -->
      <script>
        // FIXME: staging admin at internal-admin.local
        /* api_key placeholder for localhost testing */
        var greeting = "hello";
      </script>
      </html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      findings = scanner(server.url).scan[:findings]
      evidence = findings.map { |finding| finding[:evidence] }

      assert(evidence.any? { |value| value.include?("TODO") })
      assert(evidence.any? { |value| value.include?("FIXME") })
      assert(evidence.any? { |value| value.include?("api_key") })
      assert_equal(["T1592.002"], findings.first[:mitre].map { |m| m[:id] })
    end
  end

  def test_ignores_ordinary_comments
    body = "<html><!-- copyright 2026 --><script>// increments the counter</script></html>"

    FakeServer.serve("/" => { body: body }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
