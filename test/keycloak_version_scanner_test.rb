# frozen_string_literal: true

require "json"

require_relative "test_helper"

class KeycloakVersionScannerTest < Minitest::Test
  def discovery_body
    JSON.generate(
      "issuer" => "https://sso.example.com/realms/master",
      "authorization_endpoint" => "https://sso.example.com/realms/master/protocol/openid-connect/auth",
      "token_endpoint" => "https://sso.example.com/realms/master/protocol/openid-connect/token"
    )
  end

  def test_flags_affected_keycloak_version
    routes = {
      "/" => {
        body: "<html><head><title>Keycloak</title>" \
              '<meta name="generator" content="Keycloak 26.6.2"></head></html>'
      },
      "/realms/master/.well-known/openid-configuration" => { body: discovery_body },
      "/admin/" => { body: "<html><title>Keycloak Administration Console</title></html>" }
    }

    FakeServer.serve(routes) do |server|
      result = Vexora::KeycloakVersion::Scanner.new(server.url, timeout: 2).scan

      assert result[:keycloak]
      assert_equal "26.6.2", result[:version]
      assert result[:affected]
      assert_equal "https://sso.example.com/realms/master", result[:issuer]

      types = result[:findings].map { |finding| finding[:type] }
      assert_includes types, "keycloak_detected"
      assert_includes types, "keycloak_version_disclosed"
      assert_includes types, "keycloak_affected_version"
      affected = result[:findings].find { |finding| finding[:type] == "keycloak_affected_version" }
      assert_equal "high", affected[:severity]
      assert_equal "CVE-2026-18963", affected[:cve]
      assert_equal(["T1592.002"], result[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_patched_version_is_not_flagged_as_affected
    routes = {
      "/" => { body: "<html><title>Keycloak</title><p>Keycloak 26.7.2</p></html>" },
      "/realms/master/.well-known/openid-configuration" => { body: discovery_body },
      "/admin/" => { body: "<html>Keycloak Administration Console</html>" }
    }

    FakeServer.serve(routes) do |server|
      result = Vexora::KeycloakVersion::Scanner.new(server.url, timeout: 2).scan

      assert result[:keycloak]
      assert_equal "26.7.2", result[:version]
      refute result[:affected]
      refute_includes result[:findings].map { |finding| finding[:type] }, "keycloak_affected_version"
    end
  end

  def test_handles_undisclosed_version_without_claiming_affected
    routes = {
      "/" => { body: "<html><title>Keycloak</title></html>" },
      "/admin/" => { body: "<html>Keycloak Administration Console</html>" }
    }

    FakeServer.serve(routes) do |server|
      result = Vexora::KeycloakVersion::Scanner.new(server.url, timeout: 2).scan

      assert result[:keycloak]
      assert_nil result[:version]
      refute result[:affected]
      assert_includes result[:note], "Version not disclosed"
      assert_equal(["keycloak_detected"], result[:findings].map { |finding| finding[:type] })
    end
  end

  def test_non_keycloak_site_is_not_flagged
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      result = Vexora::KeycloakVersion::Scanner.new(server.url, timeout: 2).scan

      refute result[:keycloak]
      refute result[:affected]
      assert_empty result[:findings]
    end
  end

  def test_reports_error_when_unreachable
    http = StubHTTP.new { |_request| nil }
    result = Vexora::KeycloakVersion::Scanner.new("https://sso.example.com", http: http, timeout: 1).scan

    assert_equal "Failed to reach target", result[:error]
  end

  def test_version_range_boundaries
    %w[26.0.0 26.4.14 26.5.0 26.6.5 26.7.0 26.7.1].each do |version|
      assert Vexora::KeycloakVersion::Scanner.affected_version?(version), "#{version} should be affected"
    end

    %w[25.0.0 26.4.15 26.6.6 26.7.2 26.8.0].each do |version|
      refute Vexora::KeycloakVersion::Scanner.affected_version?(version), "#{version} should not be affected"
    end
  end
end
