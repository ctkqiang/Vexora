# frozen_string_literal: true

require_relative "test_helper"

class CloudBucketsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::CloudBuckets::Scanner.new(url, **options)
  end

  def test_finds_buckets_across_providers
    body = <<~HTML
      <html>
        <img src="https://my-bucket.s3.amazonaws.com/logo.png">
        <script>const backup = "s3://other-bucket/dump.sql";</script>
        <img src="https://acct.blob.core.windows.net/container/x.png">
        <img src="https://static.example.com/x.png">
      </html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      buckets = result[:findings].map { |finding| finding[:bucket] }

      assert_includes buckets, "my-bucket"
      assert_includes buckets, "other-bucket"
      assert_includes buckets, "acct.blob.core.windows.net"
      refute_includes buckets, "static.example.com"
      assert_equal(["T1530"], result[:findings].first[:mitre].map { |m| m[:id] })
    end
  end

  def test_no_buckets
    FakeServer.serve("/" => { body: "<html>plain</html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
