# frozen_string_literal: true

require "json"

require_relative "test_helper"

class K8sDashboardScannerTest < Minitest::Test
  DASHBOARD_HTML = "<html><head><title>Kubernetes Dashboard</title></head><body></body></html>"

  def test_flags_unauthenticated_namespace_access
    routes = {
      "/" => { body: DASHBOARD_HTML },
      "/api/v1/namespace" => {
        body: JSON.generate(
          "namespaces" => [
            { "objectMeta" => { "name" => "default" } },
            { "objectMeta" => { "name" => "kube-system" } }
          ],
          "errors" => []
        )
      },
      "/api/v1/me" => { body: JSON.generate("name" => "system:anonymous") },
      "/api/v1/settings/global" => { body: JSON.generate("itemsPerPage" => 10) }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::K8sDashboard::Scanner.new(server.url, timeout: 2).scan

      assert scan[:detected]
      refute scan[:authentication_required]
      assert_equal %w[default kube-system], scan[:namespaces]
      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "k8s_dashboard_detected"
      assert_includes types, "k8s_dashboard_unauthenticated"
      finding = scan[:findings].find { |entry| entry[:type] == "k8s_dashboard_unauthenticated" }
      assert_equal "high", finding[:severity]
      assert_equal(["T1046", "T1592.002"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_detects_dashboard_without_flagging_authenticated_api
    routes = {
      "/" => { body: DASHBOARD_HTML },
      "/api/v1/namespace" => { status: 401, body: "Unauthorized" },
      "/api/v1/me" => { status: 401, body: "Unauthorized" },
      "/api/v1/settings/global" => { status: 401, body: "Unauthorized" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::K8sDashboard::Scanner.new(server.url, timeout: 2).scan

      assert scan[:detected]
      assert scan[:authentication_required]
      assert_equal(["k8s_dashboard_detected"], scan[:findings].map { |finding| finding[:type] })
      refute_includes scan[:findings].map { |finding| finding[:type] }, "k8s_dashboard_unauthenticated"
    end
  end

  def test_returns_detected_false_for_other_services
    FakeServer.serve("/" => { body: "<html><title>Plain site</title></html>" }) do |server|
      scan = Vexora::K8sDashboard::Scanner.new(server.url, timeout: 2).scan

      refute scan[:detected]
      refute scan[:authentication_required]
      assert_empty scan[:findings]
    end
  end
end
