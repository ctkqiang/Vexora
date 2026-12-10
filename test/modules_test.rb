# frozen_string_literal: true

require_relative "test_helper"

class ModulesTest < Minitest::Test
  EXPECTED = %w[
    api_docs cloud_buckets comments cookies datadog dns_records endpoints favicon
    firebase http_methods pii report secrets security_headers sensitive_paths
    source_maps sri subdomains tech_fingerprint third_parties tls verbose_errors
    waf_cdn wayback
  ].freeze

  def test_all_expected_modules_are_registered
    names = ReconTool::Registry.modules.map(&:module_name).sort

    assert_equal EXPECTED, names
  end

  def test_base_classes_are_not_registered
    names = ReconTool::Registry.modules.map(&:module_name)

    refute_includes names, "responsemodule"
    refute_includes names, "pagemodule"
  end

  def test_every_module_requires_target_and_red_team_note
    ReconTool::Registry.modules.each do |klass|
      instance = klass.new
      required = instance.class.option_definitions.select { |_key, option| option.required }.keys

      assert_includes required, "TARGET", "#{klass.module_name} should require TARGET"
      assert_includes required, "RED_TEAM_NOTE", "#{klass.module_name} should require RED_TEAM_NOTE"
    end
  end

  def test_validate_raises_when_required_options_are_missing
    error = assert_raises(ReconTool::Error) { ReconTool::Modules::SecurityHeaders.new.validate! }

    assert_match(/TARGET/, error.message)
  end

  def test_page_module_parses_the_scan_scripts_flag
    subject = ReconTool::Modules::SourceMaps.new
    subject.set("SCAN_SCRIPTS", "no")
    subject.set("MAX_SCRIPTS", "5")

    options = subject.scanner_options

    refute options[:scan_scripts]
    assert_equal 5, options[:max_scripts]
  end

  def test_a_module_runs_end_to_end
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      subject = ReconTool::Modules::SecurityHeaders.new
      subject.set("TARGET", server.url)
      subject.set("RED_TEAM_NOTE", "authorised test")
      subject.validate!

      result = subject.run

      assert_equal "authorised test", result[:red_team_note]
      assert result[:findings].any?
    end
  end

  def test_report_module_exposes_skip_and_only
    keys = ReconTool::Modules::Report.option_definitions.keys

    assert_includes keys, "SKIP"
    assert_includes keys, "ONLY"
  end
end
