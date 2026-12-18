# frozen_string_literal: true

require_relative "test_helper"

class ModulesTest < Minitest::Test
  EXPECTED = %w[
    all api_docs api_versions aws azure backup_files bluetooth cache_headers censys
    cert_transparency cloud_buckets comments cookies cors crawler crossdomain csp
    datadog dns_records dnssec docker dom_sinks dot_git endpoints exposed_services
    favicon firebase forms github gitlab gitlab_api gitlab_ci grafana
    graphql_schema host_header http_methods ii2bleed jenkins jwt k8s_dashboard
    keycloak_version kibana
    known_vulns mdns method_override mixed_content mqtt mx_provider open_redirect
    passive_dns pii postmessage prometheus questdb rdap redirects report robots
    secrets security_headers security_txt sensitive_paths shodan sitemap
    source_maps spa_routes spring_actuator sri ssdp ssh subdomain_takeover
    subdomains swagger tech_fingerprint third_parties tls tls_deep vcs_dirs
    verbose_errors waf_cdn wayback websocket_endpoints well_known wifi wordpress
    zone_transfer
  ].freeze

  def test_all_expected_modules_are_registered
    names = Vexora::Registry.modules.map(&:module_name).sort

    assert_equal EXPECTED, names
  end

  def test_base_classes_are_not_registered
    names = Vexora::Registry.modules.map(&:module_name)

    refute_includes names, "responsemodule"
    refute_includes names, "pagemodule"
  end

  def test_every_module_requires_target
    Vexora::Registry.modules.each do |klass|
      instance = klass.new
      required = instance.class.option_definitions.select { |_key, option| option.required }.keys

      assert_includes required, "TARGET", "#{klass.module_name} should require TARGET"
      refute_includes required, "RED_TEAM_NOTE", "#{klass.module_name} should not require RED_TEAM_NOTE"
    end
  end

  def test_validate_raises_when_required_options_are_missing
    error = assert_raises(Vexora::Error) { Vexora::Modules::SecurityHeaders.new.validate! }

    assert_match(/TARGET/, error.message)
  end

  def test_page_module_parses_the_scan_scripts_flag
    subject = Vexora::Modules::SourceMaps.new
    subject.set("SCAN_SCRIPTS", "no")
    subject.set("MAX_SCRIPTS", "5")

    options = subject.scanner_options

    refute options[:scan_scripts]
    assert_equal 5, options[:max_scripts]
  end

  def test_a_module_runs_end_to_end
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      subject = Vexora::Modules::SecurityHeaders.new
      subject.set("TARGET", server.url)
      subject.validate!

      result = subject.run

      assert result[:findings].any?
    end
  end

  def test_report_module_exposes_skip_and_only
    keys = Vexora::Modules::Report.option_definitions.keys

    assert_includes keys, "SKIP"
    assert_includes keys, "ONLY"
  end
end
