# frozen_string_literal: true

require "json"

require_relative "test_helper"

class JenkinsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Jenkins::Scanner.new(url, **options)
  end

  def test_flags_anonymous_api_manage_and_script_console
    routes = {
      "/" => {
        body: "<html><title>Jenkins</title></html>",
        headers: { "X-Jenkins" => "2.440.1" }
      },
      "/api/json" => {
        body: JSON.generate(
          "jobs" => [{ "name" => "deploy", "url" => "https://example.com/job/deploy/", "color" => "blue" }]
        )
      },
      "/login" => { body: "login" },
      "/manage" => { body: "<h1>Manage Jenkins</h1>" },
      "/script" => { body: "<h1>Script Console</h1>" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert result[:jenkins]
      assert_equal "2.440.1", result[:version]
      assert_equal(["deploy"], result[:jobs].map { |job| job[:name] })
      assert_includes types, "jenkins_detected"
      assert_includes types, "jenkins_version_disclosed"
      assert_includes types, "jenkins_unauthenticated_api"
      assert_includes types, "jenkins_manage_exposed"
      assert_includes types, "jenkins_script_console_exposed"
    end
  end

  def test_does_not_flag_authenticated_surfaces
    routes = {
      "/" => { body: "<html><title>Jenkins</title></html>" },
      "/api/json" => { status: 403, body: "forbidden" },
      "/login" => { body: "login" },
      "/manage" => { status: 403, body: "login required" },
      "/script" => { status: 403, body: "login required" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_includes types, "jenkins_detected"
      refute_includes types, "jenkins_unauthenticated_api"
      refute_includes types, "jenkins_manage_exposed"
      refute_includes types, "jenkins_script_console_exposed"
    end
  end
end
