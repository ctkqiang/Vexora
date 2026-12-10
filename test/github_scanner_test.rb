# frozen_string_literal: true

require "json"

require_relative "test_helper"

class GithubScannerTest < Minitest::Test
  def org_body
    JSON.generate(
      "login" => "acme",
      "name" => "Acme",
      "company" => "Acme Inc",
      "blog" => "https://acme.example",
      "location" => "Earth",
      "public_repos" => 2,
      "followers" => 10,
      "created_at" => "2010-01-01T00:00:00Z"
    )
  end

  def repos_body
    JSON.generate(
      [
        {
          "name" => "acme-secrets",
          "full_name" => "acme/acme-secrets",
          "html_url" => "https://github.com/acme/acme-secrets",
          "archived" => false,
          "private" => false
        },
        {
          "name" => "website",
          "full_name" => "acme/website",
          "html_url" => "https://github.com/acme/website",
          "archived" => true,
          "private" => false
        }
      ]
    )
  end

  def test_enumerates_an_organization
    http = StubHTTP.new do |request|
      case request[:url]
      when %r{/orgs/acme\z} then StubHTTP::Response.new(200, org_body)
      when %r{/orgs/acme/repos} then StubHTTP::Response.new(200, repos_body)
      else StubHTTP::Response.new(404, "{}")
      end
    end

    result = Vexora::Github::Scanner.new("https://github.com/acme", http: http).scan
    types = result[:findings].map { |finding| finding[:type] }

    assert_equal "organization", result[:type]
    assert_equal 2, result[:repositories].size
    assert_includes types, "github_sensitive_repository_name"
    assert_includes types, "github_archived_repository"
  end

  def test_describes_a_repository_and_workflows
    repo = JSON.generate(
      "name" => "app",
      "full_name" => "acme/app",
      "html_url" => "https://github.com/acme/app",
      "archived" => false,
      "private" => false,
      "security_and_analysis" => {
        "secret_scanning" => { "status" => "disabled" },
        "secret_scanning_push_protection" => { "status" => "disabled" }
      }
    )
    workflows = JSON.generate(
      "total_count" => 1,
      "workflows" => [
        { "name" => "CI", "path" => ".github/workflows/ci.yml", "state" => "active" }
      ]
    )

    http = StubHTTP.new do |request|
      case request[:url]
      when %r{/repos/acme/app/actions/workflows} then StubHTTP::Response.new(200, workflows)
      when %r{/repos/acme/app\z} then StubHTTP::Response.new(200, repo)
      else StubHTTP::Response.new(404, "{}")
      end
    end

    result = Vexora::Github::Scanner.new("acme/app", http: http).scan
    types = result[:findings].map { |finding| finding[:type] }

    assert_equal "repository", result[:type]
    assert_equal "app", result[:repository][:name]
    assert_equal "CI", result[:workflows].first[:name]
    assert_includes types, "github_secret_scanning_disabled"
    assert_includes types, "github_push_protection_disabled"
  end

  def test_sends_the_token_when_configured
    headers = nil
    http = StubHTTP.new do |request|
      headers = request[:headers]
      StubHTTP::Response.new(200, org_body)
    end

    Vexora::Github::Scanner.new("acme", http: http, token: "ghp_example").scan

    assert_equal "Bearer ghp_example", headers["Authorization"]
  end

  def test_reports_a_missing_owner
    http = StubHTTP.new { |_request| StubHTTP::Response.new(404, "{}") }

    result = Vexora::Github::Scanner.new("missing-owner", http: http).scan

    assert_equal "GitHub owner not found", result[:error]
  end

  def test_rejects_an_invalid_target
    result = Vexora::Github::Scanner.new("not a valid target!", http: StubHTTP.new { |_request| nil }).scan

    assert_equal "Could not parse GitHub owner/repository", result[:error]
  end
end
