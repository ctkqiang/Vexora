# frozen_string_literal: true

require_relative "test_helper"

class SensitivePathsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::SensitivePaths::Scanner.new(url, **options)
  end

  def test_reports_reachable_and_protected_paths
    routes = {
      "/" => { body: "<html>home</html>" },
      "/.env" => { body: "SECRET_KEY=abc" },
      "/server-status" => { status: 403, body: "forbidden" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      by_path = result[:findings].to_h { |finding| [finding[:path], finding] }

      assert_equal 2, result[:findings].size
      assert_equal "high", by_path["/.env"][:severity]
      assert_equal "environment_file", by_path["/.env"][:type]
      assert_equal "medium", by_path["/server-status"][:severity]
      assert_equal(%w[T1595.002 T1595.003 T1552.001], by_path["/.env"][:mitre].map { |m| m[:id] })
    end
  end

  def test_fetch_failure_returns_an_error_hash
    server = FakeServer.new("/" => { body: "x" })
    url = server.url
    server.stop

    result = nil
    _out, err = capture_io { result = scanner(url).scan }

    assert_equal "Failed to retrieve page", result[:error]
    assert_match(/HTTP GET failed/, err)
  end
end
