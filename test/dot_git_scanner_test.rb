# frozen_string_literal: true

require_relative "test_helper"

class DotGitScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::DotGit::Scanner.new(url, **options)
  end

  def test_detects_an_exposed_git_directory
    routes = {
      "/.git/HEAD" => { body: "ref: refs/heads/main\n" },
      "/.git/config" => {
        body: "[remote \"origin\"]\n\turl = https://user:secret@gitlab.example.com/group/proj.git\n"
      },
      "/.git/index" => { body: "DIRC" },
      "/.git/logs/HEAD" => { body: "0000000 1111111\n" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert result[:exposed]
      assert result[:cloneable]
      assert_includes result[:artifacts], "config"
      assert_equal ["https://user:secret@gitlab.example.com/group/proj.git"], result[:remotes]

      types = result[:findings].map { |finding| finding[:type] }
      assert_includes types, "git_directory_exposed"
      assert_includes types, "git_config_exposed"
      assert_includes types, "git_index_exposed"
      assert_includes types, "git_logs_exposed"
    end
  end

  def test_redacts_remote_credentials_when_requested
    routes = {
      "/.git/HEAD" => { body: "ref: refs/heads/main\n" },
      "/.git/config" => {
        body: "[remote \"origin\"]\n\turl = https://user:secret@gitlab.example.com/group/proj.git\n"
      }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url, redact: true).scan

      assert_equal ["https://[redacted]@gitlab.example.com/group/proj.git"], result[:remotes]
    end
  end

  def test_a_soft_404_is_not_flagged
    FakeServer.serve("/.git/HEAD" => { body: "<html>not found</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:exposed]
      assert_empty result[:findings]
    end
  end
end
