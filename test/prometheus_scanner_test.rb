# frozen_string_literal: true

require "json"

require_relative "test_helper"

class PrometheusScannerTest < Minitest::Test
  def test_detects_prometheus_and_exposed_config_targets_and_rules
    yaml = <<~YAML
      global:
        scrape_interval: 15s
      scrape_configs:
      - job_name: node
        basic_auth:
          password: secret
    YAML

    routes = {
      "/" => { body: "<html><head><title>Prometheus</title></head></html>" },
      "/api/v1/status/buildinfo" => {
        body: JSON.generate("status" => "success", "data" => { "version" => "2.45.0" })
      },
      "/api/v1/status/config" => {
        body: JSON.generate("status" => "success", "data" => { "yaml" => yaml })
      },
      "/api/v1/targets" => {
        body: JSON.generate(
          "status" => "success",
          "data" => {
            "activeTargets" => [
              {
                "labels" => { "job" => "node", "instance" => "localhost:9100" },
                "scrapeUrl" => "http://localhost:9100/metrics"
              }
            ]
          }
        )
      },
      "/api/v1/rules" => {
        body: JSON.generate(
          "status" => "success",
          "data" => { "groups" => [{ "name" => "g1" }, { "name" => "g2" }] }
        )
      }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Prometheus::Scanner.new(server.url, timeout: 2).scan

      assert scan[:prometheus]
      assert_equal "2.45.0", scan[:version]
      refute scan[:authentication_required]
      assert_equal ["node"], scan[:config_jobs]
      assert scan[:secrets_in_config]
      assert_equal 1, scan[:active_target_count]
      assert_equal 2, scan[:rule_group_count]

      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "prometheus_detected"
      assert_includes types, "prometheus_version_disclosed"
      assert_includes types, "prometheus_config_secrets_exposed"
      assert_includes types, "prometheus_targets_exposed"
      assert_includes types, "prometheus_rules_exposed"
      config_finding = scan[:findings].find { |finding| finding[:type] == "prometheus_config_secrets_exposed" }
      assert_equal "high", config_finding[:severity]
      assert_equal(["T1046", "T1592.002", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_authenticated_prometheus_does_not_flag_api_exposure
    routes = {
      "/" => { body: "<html><title>Prometheus</title></html>" },
      "/api/v1/status/buildinfo" => {
        body: JSON.generate("status" => "success", "data" => { "version" => "2.45.0" })
      },
      "/api/v1/status/config" => { status: 401, body: "Unauthorized" },
      "/api/v1/targets" => { status: 401, body: "Unauthorized" },
      "/api/v1/rules" => { status: 401, body: "Unauthorized" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Prometheus::Scanner.new(server.url, timeout: 2).scan

      assert scan[:prometheus]
      assert scan[:authentication_required]
      assert_equal(%w[prometheus_detected prometheus_version_disclosed],
                   scan[:findings].map { |finding| finding[:type] })
    end
  end

  def test_returns_no_findings_for_other_services
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      scan = Vexora::Prometheus::Scanner.new(server.url, timeout: 2).scan

      refute scan[:prometheus]
      assert_empty scan[:findings]
    end
  end
end
