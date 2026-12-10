# frozen_string_literal: true

require_relative "test_helper"

class HttpTest < Minitest::Test
  def test_normalize_adds_https_when_missing
    assert_equal "https://example.com", ReconTool::HTTP.normalize("example.com")
    assert_equal "http://example.com", ReconTool::HTTP.normalize("http://example.com")
  end

  def test_host_extracts_the_hostname
    assert_equal "example.com", ReconTool::HTTP.host("example.com")
    assert_equal "example.com", ReconTool::HTTP.host("https://example.com/path?q=1")
  end

  def test_join_resolves_relative_paths
    assert_equal "https://example.com/a/b.js", ReconTool::HTTP.join("https://example.com/", "/a/b.js")
    assert_equal "https://example.com/a/b.js", ReconTool::HTTP.join("https://example.com/a/", "b.js")
  end

  def test_join_returns_nil_for_invalid_input
    assert_nil ReconTool::HTTP.join("https://example.com/", "http://[")
  end

  def test_same_origin_compares_hosts
    assert ReconTool::HTTP.same_origin?("https://example.com/a.js", "https://example.com/")
    refute ReconTool::HTTP.same_origin?("https://cdn.example.net/a.js", "https://example.com/")
  end

  def test_line_number_counts_newlines
    content = "one\ntwo\nthree"

    assert_equal 1, ReconTool::HTTP.line_number(content, 0)
    assert_equal 2, ReconTool::HTTP.line_number(content, content.index("two"))
    assert_equal 3, ReconTool::HTTP.line_number(content, content.index("three"))
  end

  def test_extract_script_urls_keeps_only_same_origin
    html = <<~HTML
      <html>
        <script src="/local.js"></script>
        <script src="https://cdn.example.net/remote.js"></script>
        <script src="data:text/javascript;base64,AAAA"></script>
        <script src="//example.com/proto.js"></script>
      </html>
    HTML

    urls = ReconTool::HTTP.extract_script_urls(html, "https://example.com/")

    assert_includes urls, "https://example.com/local.js"
    refute_includes urls, "https://cdn.example.net/remote.js"
    assert_includes urls, "https://example.com/proto.js"
  end
end
