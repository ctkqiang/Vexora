# frozen_string_literal: true

require_relative "test_helper"

class ZoneTransferScannerTest < Minitest::Test
  Record = Struct.new(:name)

  def test_attempts_axfr_against_each_nameserver
    resolver = StubResolver.new("example.com" => [Record.new("ns1.example.com")])

    result = Vexora::ZoneTransfer::Scanner.new("example.com", resolver: resolver, timeout: 2).scan

    assert_equal ["ns1.example.com"], result[:nameservers]
    refute result[:vulnerable]
    assert_equal 1, result[:attempts].size
  end

  def test_no_nameservers_is_reported
    result = Vexora::ZoneTransfer::Scanner.new("example.com", resolver: StubResolver.new({})).scan

    assert_equal "No nameservers found", result[:error]
  end
end
