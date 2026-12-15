# frozen_string_literal: true

require "json"

require_relative "test_helper"

class GrafanaScannerTest < Minitest::Test
  def test_detects_grafana_and_anonymous_api_exposure
    routes = {
      "/" => { body: "<html><head><title>Grafana</title></head></html>" },
      "/api/health" => {
        body: JSON.generate("commit" => "abc123", "database" => "ok", "version" => "10.4.0")
      },
      "/api/search?query=" => {
        body: JSON.generate(
          [
            { "uid" => "d1", "title" => "Prod Overview", "url" => "/d/d1/prod", "type" => "dash-db" }
          ]
        )
      },
      "/api/datasources" => {
        body: JSON.generate(
          [{ "name" => "Prometheus", "type" => "prometheus", "url" => "http://prom:9090" }]
        )
      },
      "/api/users" => { status: 401, body: "Unauthorized" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Grafana::Scanner.new(server.url, timeout: 2).scan

      assert scan[:grafana]
      assert_equal "10.4.0", scan[:version]
      assert_equal "ok", scan[:database]
      assert scan[:anonymous_access]
      assert_equal 1, scan[:dashboard_count]
      assert_equal "Prod Overview", scan[:dashboards].first[:title]
      assert_equal 1, scan[:datasource_count]
      assert_equal "Prometheus", scan[:datasources].first[:name]
      refute scan[:users_exposed]

      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "grafana_detected"
      assert_includes types, "grafana_version_disclosed"
      assert_includes types, "grafana_anonymous_access"
      assert_includes types, "grafana_datasources_exposed"
      assert_equal(["T1046", "T1592.002", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_authenticated_grafana_does_not_flag_exposed_apis
    routes = {
      "/" => { body: "<html><title>Grafana</title></html>" },
      "/api/health" => {
        body: JSON.generate("commit" => "abc123", "database" => "ok", "version" => "10.4.0")
      },
      "/api/search?query=" => { status: 401, body: "Unauthorized" },
      "/api/datasources" => { status: 401, body: "Unauthorized" },
      "/api/users" => { status: 401, body: "Unauthorized" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Grafana::Scanner.new(server.url, timeout: 2).scan

      assert scan[:grafana]
      refute scan[:anonymous_access]
      assert_equal(%w[grafana_detected grafana_version_disclosed],
                   scan[:findings].map { |finding| finding[:type] })
    end
  end

  def test_returns_no_findings_for_other_services
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      scan = Vexora::Grafana::Scanner.new(server.url, timeout: 2).scan

      refute scan[:grafana]
      assert_empty scan[:findings]
    end
  end
end
