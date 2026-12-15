# frozen_string_literal: true

require "json"

require_relative "test_helper"

class KibanaScannerTest < Minitest::Test
  def test_detects_kibana_and_exposed_spaces_and_saved_objects
    routes = {
      "/" => {
        body: "<html><head><title>Kibana</title></head></html>",
        headers: { "kbn-version" => "8.13.4", "kbn-name" => "kibana" }
      },
      "/api/status" => {
        body: JSON.generate(
          "version" => { "number" => "8.13.4" },
          "status" => { "overall" => { "level" => "green" } }
        )
      },
      "/api/spaces/space" => {
        body: JSON.generate(
          [{ "id" => "default", "name" => "Default" }, { "id" => "ops", "name" => "Ops" }]
        )
      },
      "/api/saved_objects/_find?type=dashboard" => {
        body: JSON.generate(
          "total" => 3,
          "saved_objects" => [{ "id" => "1", "type" => "dashboard", "attributes" => { "title" => "Prod" } }]
        )
      }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Kibana::Scanner.new(server.url, timeout: 2).scan

      assert scan[:kibana]
      assert_equal "8.13.4", scan[:version]
      assert_equal "green", scan[:status_level]
      refute scan[:authentication_required]
      assert scan[:spaces_exposed]
      assert_equal 2, scan[:spaces_count]
      assert scan[:saved_objects_exposed]
      assert_equal 3, scan[:saved_objects_count]

      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "kibana_detected"
      assert_includes types, "kibana_version_disclosed"
      assert_includes types, "kibana_spaces_exposed"
      assert_includes types, "kibana_saved_objects_exposed"
      assert_equal(["T1046", "T1592.002", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_authenticated_kibana_does_not_flag_api_exposure
    routes = {
      "/" => { body: "<html><title>Kibana</title></html>" },
      "/api/status" => {
        body: JSON.generate(
          "version" => { "number" => "8.13.4" },
          "status" => { "overall" => { "level" => "green" } }
        )
      },
      "/api/spaces/space" => { status: 401, body: "Unauthorized" },
      "/api/saved_objects/_find?type=dashboard" => { status: 401, body: "Unauthorized" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::Kibana::Scanner.new(server.url, timeout: 2).scan

      assert scan[:kibana]
      assert scan[:authentication_required]
      refute scan[:spaces_exposed]
      refute scan[:saved_objects_exposed]
      assert_equal(%w[kibana_detected kibana_version_disclosed],
                   scan[:findings].map { |finding| finding[:type] })
    end
  end

  def test_returns_no_findings_for_other_services
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      scan = Vexora::Kibana::Scanner.new(server.url, timeout: 2).scan

      refute scan[:kibana]
      assert_empty scan[:findings]
    end
  end
end
