# frozen_string_literal: true

require_relative "test_helper"

class CrossdomainScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Crossdomain::Scanner.new(url, **options)
  end

  def test_flags_wildcard_flash_policy
    body = <<~XML
      <?xml version="1.0"?>
      <cross-domain-policy>
        <allow-access-from domain="*" secure="false"/>
      </cross-domain-policy>
    XML

    FakeServer.serve("/crossdomain.xml" => { body: body }) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_includes types, "flash_crossdomain_wildcard"
      assert_includes types, "crossdomain_insecure_transport"
      assert_equal ["*"], result[:policies].first[:allowed_domains]
      refute result[:policies].first.key?(:body)
      assert_equal 1, result[:summary][:by_severity]["high"]
      assert_equal 1, result[:summary][:by_severity]["medium"]
    end
  end

  def test_flags_wildcard_silverlight_policy
    body = <<~XML
      <?xml version="1.0"?>
      <access-policy>
        <cross-domain-access>
          <policy>
            <allow-from><domain uri="*"/></allow-from>
            <grant-to><resource path="/" include-subpaths="true"/></grant-to>
          </policy>
        </cross-domain-access>
      </access-policy>
    XML

    FakeServer.serve("/clientaccesspolicy.xml" => { body: body }) do |server|
      result = scanner(server.url).scan
      finding = result[:findings].find { |entry| entry[:type].include?("silverlight") }

      refute_nil finding
      assert_equal "high", finding[:severity]
    end
  end

  def test_restrictive_policy_is_reported_as_exposed
    body = '<cross-domain-policy><allow-access-from domain="trusted.example"/></cross-domain-policy>'

    FakeServer.serve("/crossdomain.xml" => { body: body }) do |server|
      result = scanner(server.url).scan
      finding = result[:findings].first

      assert_equal "flash_crossdomain_exposed", finding[:type]
      assert_equal "low", finding[:severity]
    end
  end

  def test_reports_no_findings_when_policies_are_absent
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan

      assert_equal 2, result[:probed]
      assert_empty result[:policies]
      assert_empty result[:findings]
      assert_equal 0, result[:summary][:total]
    end
  end
end
