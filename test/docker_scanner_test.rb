# frozen_string_literal: true

require "json"

require_relative "test_helper"

class DockerScannerTest < Minitest::Test
  def routes
    {
      "/version" => {
        body: JSON.generate(
          "Version" => "24.0.7",
          "ApiVersion" => "1.43",
          "Os" => "linux",
          "Arch" => "amd64",
          "KernelVersion" => "6.1.0",
          "GoVersion" => "go1.20.10"
        )
      },
      "/info" => {
        body: JSON.generate(
          "Name" => "docker-host",
          "ServerVersion" => "24.0.7",
          "OperatingSystem" => "Ubuntu 22.04",
          "Architecture" => "x86_64",
          "KernelVersion" => "6.1.0",
          "ContainersRunning" => 1,
          "Containers" => 2,
          "Images" => 5,
          "NCPU" => 4,
          "MemTotal" => 8_589_934_592
        )
      },
      "/containers/json?all=1" => {
        body: JSON.generate(
          [
            {
              "Id" => "abcdef1234567890abcdef",
              "Names" => ["/web"],
              "Image" => "nginx:latest",
              "State" => "running",
              "Status" => "Up 2 hours",
              "Ports" => [
                { "PrivatePort" => 80, "PublicPort" => 8080, "Type" => "tcp", "IP" => "0.0.0.0" }
              ]
            }
          ]
        )
      },
      "/images/json" => {
        body: JSON.generate([{ "RepoTags" => ["nginx:latest"] }, { "RepoTags" => ["redis:7"] }])
      },
      "/volumes" => {
        body: JSON.generate("Volumes" => [{ "Name" => "data" }])
      },
      "/networks" => {
        body: JSON.generate([{ "Name" => "bridge" }])
      }
    }
  end

  def test_unauthenticated_docker_api_is_flagged
    FakeServer.serve(routes) do |server|
      scan = Vexora::Docker::Scanner.new(server.url, timeout: 2).scan

      assert scan[:docker]
      refute scan[:authentication_required]
      assert_equal "24.0.7", scan[:version][:version]
      assert_equal "1.43", scan[:version][:api_version]
      assert_equal "docker-host", scan[:info][:name]
      assert_equal 1, scan[:container_count]
      assert_equal 2, scan[:image_count]
      assert_equal 1, scan[:volume_count]
      assert_equal 1, scan[:network_count]

      container = scan[:containers].first
      assert_equal "abcdef123456", container[:id]
      assert_equal ["web"], container[:names]
      assert_equal "nginx:latest", container[:image]
      assert_equal [{ private_port: 80, public_port: 8080, type: "tcp", ip: "0.0.0.0" }],
                   container[:ports]

      finding = scan[:findings].first
      assert_equal "docker_api_unauthenticated", finding[:type]
      assert_equal "high", finding[:severity]
      assert_equal(["T1046", "T1592.002"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_authentication_required_is_not_flagged
    FakeServer.serve("/version" => { status: 401, body: "Unauthorized" }) do |server|
      scan = Vexora::Docker::Scanner.new(server.url, timeout: 2).scan

      assert scan[:docker]
      assert scan[:authentication_required]
      assert_empty scan[:findings]
    end
  end

  def test_non_docker_http_service_is_not_flagged
    FakeServer.serve("/version" => { body: "<html>nginx</html>" }) do |server|
      scan = Vexora::Docker::Scanner.new(server.url, timeout: 2).scan

      refute scan[:docker]
      refute scan[:authentication_required]
      assert_empty scan[:findings]
    end
  end

  def test_unreachable_service_returns_error
    http = StubHTTP.new { |_req| nil }
    scan = Vexora::Docker::Scanner.new("http://127.0.0.1:2375", http: http, timeout: 1).scan

    assert_match(/Failed to reach target/, scan[:error])
  end
end
