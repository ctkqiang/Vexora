# frozen_string_literal: true

require_relative "test_helper"

class MixedContentScannerTest < Minitest::Test
  def test_flags_http_subresources_on_an_https_page
    scanner = Vexora::MixedContent::Scanner.new("https://example.com")
    resources = [{ url: "https://example.com/", content: '<script src="http://cdn.example.com/a.js"></script>' }]

    result = scanner.send(:analyze, nil, resources)

    assert result[:secure_context]
    assert_equal 1, result[:findings].size
    assert_equal "http://cdn.example.com/a.js", result[:findings].first[:resource]
  end

  def test_ignores_resources_on_a_plain_http_page
    scanner = Vexora::MixedContent::Scanner.new("http://example.com")
    resources = [{ url: "http://example.com/", content: '<script src="http://cdn.example.com/a.js"></script>' }]

    result = scanner.send(:analyze, nil, resources)

    refute result[:secure_context]
    assert_empty result[:findings]
  end
end
