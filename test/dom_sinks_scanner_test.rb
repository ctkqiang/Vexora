# frozen_string_literal: true

require_relative "test_helper"

class DomSinksScannerTest < Minitest::Test
  def test_maps_dangerous_sinks
    scanner = Vexora::DomSinks::Scanner.new("https://example.com")
    content = "el.innerHTML = x;\neval(y);\ndocument.write(z);"
    resources = [{ url: "https://example.com/app.js", content: content }]

    result = scanner.send(:analyze, nil, resources)
    types = result[:findings].map { |finding| finding[:type] }

    assert_includes types, "inner_html"
    assert_includes types, "eval"
    assert_includes types, "document_write"
    assert result[:sinks].positive?
  end

  def test_records_the_line_number
    scanner = Vexora::DomSinks::Scanner.new("https://example.com")
    resources = [{ url: "https://example.com/app.js", content: "var a = 1;\neval(b);" }]

    finding = scanner.send(:analyze, nil, resources)[:findings].find { |item| item[:type] == "eval" }

    assert_equal 2, finding[:line]
  end
end
