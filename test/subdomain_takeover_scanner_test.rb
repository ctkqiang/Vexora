# frozen_string_literal: true

require_relative "test_helper"

class SubdomainTakeoverScannerTest < Minitest::Test
  Record = Struct.new(:name)

  def test_flags_a_dangling_cname
    resolver = StubResolver.new("dangling.example.com" => [Record.new("app.herokuapp.com")])

    result = Vexora::SubdomainTakeover::Scanner.new("dangling.example.com", resolver: resolver).scan

    assert result[:dangling]
    assert_equal ["app.herokuapp.com"], result[:cname_chain]
    finding = result[:findings].first
    assert_equal "Heroku", finding[:provider]
    assert_equal "high", finding[:severity]
  end

  def test_cname_to_a_live_service_is_not_flagged
    resolver = StubResolver.new("www.example.com" => [Record.new("edge.example.net")])

    result = Vexora::SubdomainTakeover::Scanner.new("www.example.com", resolver: resolver).scan

    refute result[:dangling]
    assert_empty result[:findings]
  end

  def test_no_cname_record_is_reported
    result = Vexora::SubdomainTakeover::Scanner.new("example.com", resolver: StubResolver.new({})).scan

    assert_equal "No CNAME record", result[:error]
  end
end
