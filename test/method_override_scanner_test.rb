# frozen_string_literal: true

require_relative "test_helper"

class MethodOverrideScannerTest < Minitest::Test
  def test_flags_overrides_that_change_the_response
    http = StubHTTP.new do |request|
      if request[:headers]["X-HTTP-Method-Override"] == "DELETE"
        StubHTTP::Response.new(204)
      else
        StubHTTP::Response.new(200)
      end
    end

    result = Vexora::MethodOverride::Scanner.new("https://example.com/", http: http).scan

    assert_equal 200, result[:baseline_status]
    assert_equal 1, result[:findings].size
    assert_equal "DELETE", result[:findings].first[:override]
  end

  def test_no_findings_when_overrides_are_ignored
    http = StubHTTP.new { |_request| StubHTTP::Response.new(200) }

    result = Vexora::MethodOverride::Scanner.new("https://example.com/", http: http).scan

    assert_empty result[:findings]
  end
end
