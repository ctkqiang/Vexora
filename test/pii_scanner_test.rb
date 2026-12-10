# frozen_string_literal: true

require_relative "test_helper"

class PiiScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::Pii::Scanner.new(url, **options)
  end

  def test_harvests_emails_and_phones
    body = <<~HTML
      <html><body>
      <p>Contact alice@example.com or bob.smith+ops@example.co.uk</p>
      <p>Call +1 415 555 0132</p>
      </body></html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      values = result[:findings].map { |finding| finding[:value] }

      assert_includes values, "alice@example.com"
      assert_includes values, "bob.smith+ops@example.co.uk"
      assert_includes values, "14155550132"
      assert_equal(["T1589.002"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_ignores_asset_names_and_deduplicates
    body = '<html><img src="/logo.png"> <a href="mailto:x@y.com">x@y.com</a></html>'

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:emails]
      assert_equal(["x@y.com"], result[:findings].map { |finding| finding[:value] })
    end
  end
end
