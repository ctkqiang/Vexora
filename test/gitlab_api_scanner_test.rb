# frozen_string_literal: true

require_relative "test_helper"

class GitlabApiScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::GitlabApi::Scanner.new(url, **options)
  end

  def test_reports_unauthenticated_endpoints
    routes = {
      "/api/v4/version" => { body: '{"version":"16.7.0"}' },
      "/api/v4/projects" => { body: '[{"path_with_namespace":"group/proj"}]' },
      "/api/v4/users" => { body: '[{"username":"alice"}]' }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert result[:unauthenticated]
      types = result[:findings].map { |finding| finding[:type] }
      assert_includes types, "gitlab_version_disclosure"

      projects = result[:findings].find { |finding| finding[:collection] == "projects" }
      assert_equal 1, projects[:count]
      assert_equal ["group/proj"], projects[:names]
      assert_equal "high", projects[:severity]
    end
  end

  def test_no_endpoints_is_not_flagged
    FakeServer.serve("/" => { body: "<html></html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:unauthenticated]
      assert_empty result[:findings]
    end
  end
end
