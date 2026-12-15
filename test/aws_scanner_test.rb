# frozen_string_literal: true

require_relative "test_helper"

class AwsScannerTest < Minitest::Test
  PAGE = <<~HTML
    <html><body>
      <script src="https://acme-public.s3.amazonaws.com/app.js"></script>
      <a href="https://s3.amazonaws.com/acme-private/data.json">data</a>
      <img src="https://cdn.cloudfront.net/image.png" />
    </body></html>
  HTML

  def test_finds_buckets_and_flags_public_listing
    http = StubHTTP.new do |request|
      url = request[:url]
      if url.include?("acme-public.s3.amazonaws.com")
        StubHTTP::Response.new(200, "<ListBucketResult/>")
      elsif url.include?("acme-private.s3.amazonaws.com")
        StubHTTP::Response.new(403, "")
      else
        StubHTTP::Response.new(200, PAGE)
      end
    end

    result = Vexora::Aws::Scanner.new("https://example.com", http: http).scan
    finding = result[:findings].first

    assert_equal 2, result[:summary][:buckets]
    assert_equal 1, result[:summary][:public_buckets]
    assert_equal(["acme-public"], result[:findings].map { |entry| entry[:bucket] })
    assert_equal "high", finding[:severity]
    assert_equal ["cdn"], result[:cloudfront]
  end

  def test_retries_in_the_bucket_region
    requests = []
    http = StubHTTP.new do |request|
      url = request[:url]
      requests << url

      if url.include?("s3.eu-west-1.amazonaws.com")
        StubHTTP::Response.new(200, "<ListBucketResult/>")
      elsif url.include?("acme.s3.amazonaws.com")
        StubHTTP::Response.new(301, "", "x-amz-bucket-region" => "eu-west-1")
      else
        StubHTTP::Response.new(200, '<a href="https://acme.s3.amazonaws.com/x">x</a>')
      end
    end

    result = Vexora::Aws::Scanner.new("https://example.com", http: http).scan

    assert_equal "eu-west-1", result[:buckets].first[:region]
    assert result[:buckets].first[:public]
    assert(requests.any? { |url| url.include?("s3.eu-west-1.amazonaws.com") })
  end

  def test_reports_no_findings_without_bucket_references
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, "<html>static</html>") }

    result = Vexora::Aws::Scanner.new("https://example.com", http: http).scan

    assert_empty result[:buckets]
    assert_empty result[:findings]
  end
end
