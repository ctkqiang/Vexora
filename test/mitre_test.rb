# frozen_string_literal: true

require_relative "test_helper"

class MitreTest < Minitest::Test
  def test_resolves_a_known_technique
    result = ReconTool::Mitre.techniques(["T1528"])

    assert_equal 1, result.size
    assert_equal "T1528", result.first[:id]
    assert_equal "Steal Application Access Token", result.first[:name]
    assert_equal "Credential Access", result.first[:tactic]
  end

  def test_resolves_a_sub_technique
    result = ReconTool::Mitre.techniques(["T1078.004"])

    assert_equal "Valid Accounts: Cloud Accounts", result.first[:name]
    assert_includes result.first[:tactic], "Initial Access"
  end

  def test_accepts_a_single_id
    assert_equal(["T1528"], ReconTool::Mitre.techniques("T1528").map { |t| t[:id] })
  end

  def test_preserves_order_and_resolves_each
    ids = ReconTool::Mitre.techniques(%w[T1528 T1552.001]).map { |t| t[:id] }

    assert_equal %w[T1528 T1552.001], ids
  end

  def test_unknown_id_has_nil_metadata
    result = ReconTool::Mitre.techniques(["T9999"]).first

    assert_equal "T9999", result[:id]
    assert_nil result[:name]
    assert_nil result[:tactic]
  end

  def test_nil_returns_an_empty_array
    assert_equal [], ReconTool::Mitre.techniques(nil)
  end
end
