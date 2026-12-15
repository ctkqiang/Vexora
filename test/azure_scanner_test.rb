# frozen_string_literal: true

require_relative "test_helper"

class AzureScannerTest < Minitest::Test
  PAGE = <<~HTML
    <html><body>
      <img src="https://acmestorage.blob.core.windows.net/public-assets/logo.png" />
      <a href="https://acmestorage.blob.core.windows.net/private-data/secret.json">data</a>
      <a href="https://acme.azurewebsites.net">app</a>
      <a href="https://acme-app.cloudapp.azure.com">vm</a>
      <a href="https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/oauth2">login</a>
    </body></html>
  HTML

  def test_finds_containers_and_flags_public_listing
    http = StubHTTP.new do |request|
      url = request[:url]
      if url.include?("public-assets")
        StubHTTP::Response.new(200, "<EnumerationResults/>")
      elsif url.include?("private-data")
        StubHTTP::Response.new(403, "")
      else
        StubHTTP::Response.new(200, PAGE)
      end
    end

    result = Vexora::Azure::Scanner.new("https://example.com", http: http).scan
    finding = result[:findings].first

    assert_equal 2, result[:summary][:containers]
    assert_equal 1, result[:summary][:public_containers]
    assert_equal(["public-assets"], result[:findings].map { |entry| entry[:container] })
    assert_equal "high", finding[:severity]
    assert_equal ["acme"], result[:app_services]
    assert_equal ["acme-app"], result[:cloudapp]
    assert_equal ["00000000-0000-0000-0000-000000000000"], result[:tenants]
  end

  def test_reports_no_findings_without_azure_references
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200, "<html>static</html>") }

    result = Vexora::Azure::Scanner.new("https://example.com", http: http).scan

    assert_empty result[:blob_containers]
    assert_empty result[:findings]
    assert_empty result[:tenants]
  end
end
