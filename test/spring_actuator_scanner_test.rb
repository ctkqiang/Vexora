# frozen_string_literal: true

require "json"

require_relative "test_helper"

class SpringActuatorScannerTest < Minitest::Test
  def test_follows_actuator_links_and_flags_sensitive_endpoints
    routes = {
      "/actuator" => {
        body: JSON.generate(
          "_links" => {
            "self" => { "href" => "/actuator" },
            "env" => { "href" => "/actuator/env" },
            "heapdump" => { "href" => "/actuator/heapdump" },
            "jolokia" => { "href" => "/actuator/jolokia" },
            "mappings" => { "href" => "/actuator/mappings" },
            "shutdown" => { "href" => "/actuator/shutdown" },
            "restart" => { "href" => "/actuator/restart" }
          }
        )
      },
      "/actuator/health" => { body: JSON.generate("status" => "UP") },
      "/actuator/env" => {
        body: JSON.generate("activeProfiles" => ["prod"], "propertySources" => [])
      },
      "/actuator/heapdump" => {
        body: "JAVA PROFILE 1.0.3 fake",
        headers: { "Content-Type" => "application/octet-stream" }
      },
      "/actuator/jolokia" => { body: JSON.generate("agent" => "1.7.1", "value" => {}) },
      "/actuator/mappings" => { status: 403, body: "forbidden" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::SpringActuator::Scanner.new(server.url, timeout: 2).scan

      assert scan[:actuator]
      assert_includes scan[:root_links], "shutdown"
      assert_equal "/actuator/health", scan[:health][:path]
      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "spring_actuator_detected"
      assert_includes types, "spring_actuator_env_exposed"
      assert_includes types, "spring_actuator_heapdump_exposed"
      assert_includes types, "spring_actuator_jolokia_exposed"
      assert_includes scan[:protected], "/actuator/mappings"
      assert_equal(["T1592.002", "T1213", "T1552.001"], scan[:mitre].map { |technique| technique[:id] })

      assert(server.requests.none? { |path| path.include?("shutdown") || path.include?("restart") })
    end
  end

  def test_falls_back_to_legacy_paths_when_actuator_root_is_missing
    routes = {
      "/actuator" => { status: 404, body: "not found" },
      "/actuator/health" => { status: 404, body: "not found" },
      "/health" => { body: JSON.generate("status" => "UP") },
      "/env" => {
        body: JSON.generate("propertySources" => [{ "name" => "systemEnvironment" }])
      }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::SpringActuator::Scanner.new(server.url, timeout: 2).scan

      assert scan[:actuator]
      env = scan[:findings].find { |finding| finding[:type] == "spring_actuator_env_exposed" }
      refute_nil env
      assert_equal "/env", env[:path]
      assert_equal "high", env[:severity]
    end
  end

  def test_returns_no_findings_for_non_spring_targets
    FakeServer.serve("/" => { body: "<html>plain site</html>" }) do |server|
      scan = Vexora::SpringActuator::Scanner.new(server.url, timeout: 2).scan

      refute scan[:actuator]
      assert_empty scan[:findings]
    end
  end
end
