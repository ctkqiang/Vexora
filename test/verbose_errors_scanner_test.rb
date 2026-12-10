# frozen_string_literal: true

require_relative "test_helper"

class VerboseErrorsScannerTest < Minitest::Test
  def scanner(url, **options)
    ReconTool::VerboseErrors::Scanner.new(url, **options)
  end

  def test_detects_sql_errors
    body = "<html><body>Warning: mysqli_query(): SQL syntax error near 'SELECT'</body></html>"

    FakeServer.serve("/" => { body: body }) do |server|
      findings = scanner(server.url).scan[:findings]
      types = findings.map { |finding| finding[:type] }

      assert_includes types, "sql_error"
      assert_equal(["T1592.002"], findings.first[:mitre].map { |m| m[:id] })
    end
  end

  def test_detects_stack_traces_and_paths
    body = <<~HTML
      <html><body>
      <pre>Traceback (most recent call last): File "/var/www/app.py"</pre>
      </body></html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      types = scanner(server.url).scan[:findings].map { |finding| finding[:type] }

      assert_includes types, "stack_trace"
      assert_includes types, "path_disclosure"
    end
  end

  def test_clean_page_has_no_findings
    FakeServer.serve("/" => { body: "<html><body>all good</body></html>" }) do |server|
      assert_empty scanner(server.url).scan[:findings]
    end
  end
end
