# frozen_string_literal: true

require_relative "test_helper"

class DnsScannerTest < Minitest::Test
  class FakeResolver
    def initialize(map)
      @map = map
    end

    def getresources(domain, klass)
      @map[[domain, klass]] || []
    end
  end

  A = Struct.new(:address)
  MX = Struct.new(:preference, :exchange)
  NS = Struct.new(:name)
  TXT = Struct.new(:strings)

  RES = Resolv::DNS::Resource::IN

  def resolver(map)
    ReconTool::Dns::Scanner.new("example.com", resolver: FakeResolver.new(map))
  end

  def test_collects_records_and_email_posture
    map = {
      ["example.com", RES::A] => [A.new("93.184.216.34")],
      ["example.com", RES::MX] => [MX.new(10, "mail.example.com")],
      ["example.com", RES::NS] => [NS.new("ns1.example.com")],
      ["example.com", RES::TXT] => [TXT.new(["v=spf1 -all"])],
      ["_dmarc.example.com", RES::TXT] => [TXT.new(["v=DMARC1; p=reject"])]
    }

    result = resolver(map).scan

    assert_equal ["93.184.216.34"], result[:records]["A"]
    assert_equal ["10 mail.example.com"], result[:records]["MX"]
    assert_equal "v=spf1 -all", result[:spf]
    assert_equal "v=DMARC1; p=reject", result[:dmarc]
    assert_empty result[:findings]
    assert_equal(["T1590.002"], result[:mitre].map { |m| m[:id] })
  end

  def test_flags_missing_spf_and_dmarc
    map = { ["example.com", RES::A] => [A.new("93.184.216.34")] }

    types = resolver(map).scan[:findings].map { |finding| finding[:type] }

    assert_includes types, "missing_spf"
    assert_includes types, "missing_dmarc"
  end

  def test_records_helpers_are_pure
    assert_equal "v=spf1 -all", ReconTool::Dns::Records.spf(["v=spf1 -all"])
    assert_nil ReconTool::Dns::Records.spf(["unrelated"])
    assert_equal "v=DMARC1", ReconTool::Dns::Records.dmarc(["v=DMARC1"])
  end
end
