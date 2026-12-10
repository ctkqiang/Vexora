# frozen_string_literal: true

require_relative "test_helper"

class MxProviderScannerTest < Minitest::Test
  Record = Struct.new(:preference, :exchange)

  def test_attributes_the_domain_to_a_provider
    resolver = StubResolver.new("example.com" => [Record.new(10, "aspmx.l.google.com")])

    result = Vexora::MxProvider::Scanner.new("example.com", resolver: resolver).scan

    assert_equal ["10 aspmx.l.google.com"], result[:mx]
    assert_equal ["Google Workspace"], result[:providers]
  end

  def test_no_mx_records_is_reported
    result = Vexora::MxProvider::Scanner.new("example.com", resolver: StubResolver.new({})).scan

    assert_equal "No MX records found", result[:error]
  end
end
