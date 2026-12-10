# frozen_string_literal: true

require_relative "test_helper"

class TlsDeepScannerTest < Minitest::Test
  def test_reports_no_protocols_for_an_unreachable_host
    result = Vexora::TlsDeep::Scanner.new("https://127.0.0.1", port: 1, timeout: 1).scan

    assert_empty result[:protocols]
    assert_empty result[:findings]
    assert_equal 1, result[:port]
  end
end
