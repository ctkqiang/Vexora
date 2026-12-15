# frozen_string_literal: true

require_relative "test_helper"

class MitreTest < Minitest::Test
  def test_resolves_a_known_technique
    result = Vexora::Mitre.techniques(["T1528"])

    assert_equal 1, result.size
    assert_equal "T1528", result.first[:id]
    assert_equal "Steal Application Access Token", result.first[:name]
    assert_equal "Credential Access", result.first[:tactic]
  end

  def test_resolves_a_sub_technique
    result = Vexora::Mitre.techniques(["T1078.004"])

    assert_equal "Valid Accounts: Cloud Accounts", result.first[:name]
    assert_includes result.first[:tactic], "Initial Access"
  end

  def test_accepts_a_single_id
    assert_equal(["T1528"], Vexora::Mitre.techniques("T1528").map { |t| t[:id] })
  end

  def test_preserves_order_and_resolves_each
    ids = Vexora::Mitre.techniques(%w[T1528 T1552.001]).map { |t| t[:id] }

    assert_equal %w[T1528 T1552.001], ids
  end

  def test_unknown_id_has_nil_metadata
    result = Vexora::Mitre.techniques(["T9999"]).first

    assert_equal "T9999", result[:id]
    assert_nil result[:name]
    assert_nil result[:tactic]
  end

  def test_nil_returns_an_empty_array
    assert_equal [], Vexora::Mitre.techniques(nil)
  end

  def test_every_registered_module_has_a_complete_mapping
    Vexora::Registry.modules.each do |klass|
      assert Vexora::Mitre.covered_module?(klass.module_name),
             "#{klass.module_name} has no module-level MITRE mapping"

      mapping = Vexora::Mitre.for_module(klass.module_name)
      refute_empty mapping, "#{klass.module_name} has an empty MITRE mapping"
      assert(mapping.all? { |technique| technique[:name] && technique[:tactic] })
    end
  end

  def test_every_module_mapping_id_is_defined
    mapped = Vexora::Mitre::MODULE_TECHNIQUES.values.flatten.uniq
    missing = mapped.reject { |id| Vexora::Mitre::TECHNIQUES.key?(id) }

    assert_empty missing
  end

  def test_aggregator_mapping_covers_every_module_technique
    expected = Vexora::Mitre::MODULE_TECHNIQUES.values.flatten.uniq.sort

    assert_equal(expected, Vexora::Mitre.for_module("all").map { |technique| technique[:id] })
    assert_equal(expected, Vexora::Mitre.for_module("report").map { |technique| technique[:id] })
  end

  def test_attach_adds_a_module_mapping
    result = Vexora::Mitre.attach({ findings: [] }, "cookies")

    assert_equal(["T1539"], result[:mitre].map { |technique| technique[:id] })
    assert_equal "Steal Web Session Cookie", result[:mitre].first[:name]
  end

  def test_attach_preserves_an_existing_mapping
    existing = [{ id: "T9999" }]
    result = Vexora::Mitre.attach({ mitre: existing }, "cookies")

    assert_same existing, result[:mitre]
  end

  def test_all_technique_ids_in_the_source_are_defined
    files = Dir[File.expand_path("../lib/Vexora/**/*.rb", __dir__)]
    used = files.flat_map { |file| File.read(file).scan(/T\d{4}(?:\.\d{3})?/) }.uniq
    missing = used.reject { |id| Vexora::Mitre::TECHNIQUES.key?(id) }

    assert_empty missing
  end

  def test_each_scanner_mapping_is_reflected_in_the_module_index
    files = Dir[File.expand_path("../lib/Vexora/modules/*/scanner.rb", __dir__)]

    files.each do |file|
      name = File.basename(File.dirname(file))
      ids = File.read(file).scan(/T\d{4}(?:\.\d{3})?/).uniq
      mapped = Vexora::Mitre::MODULE_TECHNIQUES.fetch(name, [])
      missing = ids - mapped

      assert_empty missing, "#{name} scanner ids missing from MODULE_TECHNIQUES: #{missing.join(", ")}"
    end
  end
end
