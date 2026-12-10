# frozen_string_literal: true

require_relative "test_helper"

class GitlabScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Gitlab::Scanner.new(url, **options)
  end

  def test_fingerprints_from_headers_and_paths
    routes = {
      "/" => {
        body: "<html>GitLab Community Edition</html>",
        headers: { "X-Gitlab-Meta" => "{\"version\":1}" }
      },
      "/users/sign_up" => { body: "<html>sign up</html>" },
      "/api/v4/version" => { body: '{"version":"16.7.0-pre","revision":"abc"}' },
      "/-/health" => { body: "GitLab OK" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert result[:gitlab]
      assert_equal "16.7.0-pre", result[:version]
      assert result[:sign_up_open]
      assert result[:health_exposed]

      types = result[:findings].map { |finding| finding[:type] }
      assert_includes types, "gitlab_detected"
      assert_includes types, "gitlab_version"
      assert_includes types, "gitlab_open_registration"
      assert_includes types, "gitlab_health_exposed"
    end
  end

  def test_non_gitlab_host_is_not_flagged
    FakeServer.serve("/" => { body: "<html>hello</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:gitlab]
      assert_empty result[:findings]
    end
  end
end
