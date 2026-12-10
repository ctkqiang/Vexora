# frozen_string_literal: true

require_relative "test_helper"

class DnssecScannerTest < Minitest::Test
  def test_detects_published_dnssec_records
    query = lambda do |_name, type|
      type == :dnskey ? { answers: [{ type: "DNSKEY" }] } : { answers: [] }
    end

    result = Vexora::Dnssec::Scanner.new("example.com", query: query).scan

    assert result[:dnssec]
    assert_equal 1, result[:dnskey_records]
    assert_empty result[:findings]
  end

  def test_flags_missing_dnssec
    query = ->(_name, _type) { { answers: [] } }

    result = Vexora::Dnssec::Scanner.new("example.com", query: query).scan
    types = result[:findings].map { |finding| finding[:type] }

    refute result[:dnssec]
    assert_equal ["missing_dnssec"], types
  end
end
