# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Github
    # Queries the public GitHub API for an organization, user or repository and
    # reports public repositories, workflows and basic security posture.
    class Scanner
      MITRE = ["T1593.003", "T1596"].freeze
      API = "https://api.github.com"
      SENSITIVE_NAME = /secret|token|credential|key|backup|internal|infra|terraform|deploy|k8s|prod/i.freeze

      def initialize(target, http: Vexora::HTTP, token: nil, max_repos: 100, timeout: 10)
        @target = target.to_s.strip
        @http = http
        @token = token.to_s.strip.empty? ? ENV["GITHUB_TOKEN"].to_s : token.to_s
        @max_repos = [max_repos.to_i, 1].max
        @timeout = timeout
      end

      def scan
        owner, repo = parse_target
        return { target: @target, error: "Could not parse GitHub owner/repository" } unless owner

        repo ? describe_repo(owner, repo) : describe_owner(owner)
      end

      private

      def parse_target
        value = @target.sub(%r{\Ahttps?://}i, "")
        value = value.sub(%r{\A(?:www\.)?github\.com/}i, "")
        value = value.sub(%r{\Aapi\.github\.com/(?:orgs|users)/}i, "")
        value = value.sub(%r{\Aapi\.github\.com/repos/}i, "")
        parts = value.split("/").reject(&:empty?)
        return [nil, nil] if parts.empty?

        owner = parts[0]
        repo = parts[1]&.sub(/\.git\z/i, "")

        return [nil, nil] unless owner.match?(/\A[A-Za-z0-9-]+\z/)
        return [nil, nil] if repo && !repo.match?(/\A[A-Za-z0-9._-]+\z/)

        [owner, repo]
      end

      def describe_owner(owner)
        status, parsed = get("/orgs/#{owner}")
        kind = "organization"

        if status != 200
          status, parsed = get("/users/#{owner}")
          kind = "user"
        end

        return { target: @target, error: "GitHub owner not found" } unless status == 200 && parsed.is_a?(Hash)

        repos_status, repos = get(repos_path(owner, kind))
        repos = repos_status == 200 && repos.is_a?(Array) ? repos.first(@max_repos) : []
        findings = repo_findings(repos)

        {
          target: @target,
          type: kind,
          login: parsed["login"],
          name: parsed["name"],
          company: parsed["company"],
          blog: parsed["blog"],
          location: parsed["location"],
          public_repos: parsed["public_repos"],
          followers: parsed["followers"],
          created_at: parsed["created_at"],
          repositories: repos.map { |repo| repository_entry(repo) },
          findings: findings,
          summary: summarize(findings, repos)
        }
      end

      def describe_repo(owner, repo)
        status, parsed = get("/repos/#{owner}/#{repo}")
        return { target: @target, error: "GitHub repository not found" } unless status == 200 && parsed.is_a?(Hash)

        _workflow_status, workflows = get("/repos/#{owner}/#{repo}/actions/workflows")
        workflows = workflows.is_a?(Hash) ? Array(workflows["workflows"]) : []
        findings = repo_security_findings(parsed)

        {
          target: @target,
          type: "repository",
          repository: repository_entry(parsed),
          workflows: workflows.map { |workflow| workflow_entry(workflow) },
          findings: findings,
          summary: summarize(findings, [parsed])
        }
      end

      def repos_path(owner, kind)
        if kind == "organization"
          "/orgs/#{owner}/repos?per_page=100&type=public"
        else
          "/users/#{owner}/repos?per_page=100&type=owner"
        end
      end

      def repository_entry(repo)
        {
          name: repo["name"],
          full_name: repo["full_name"],
          url: repo["html_url"],
          description: repo["description"],
          private: repo["private"],
          fork: repo["fork"],
          archived: repo["archived"],
          disabled: repo["disabled"],
          language: repo["language"],
          default_branch: repo["default_branch"],
          updated_at: repo["updated_at"]
        }
      end

      def workflow_entry(workflow)
        {
          name: workflow["name"],
          path: workflow["path"],
          state: workflow["state"],
          url: workflow["html_url"]
        }
      end

      def repo_findings(repos)
        repos.flat_map do |repo|
          findings = []
          full_name = repo["full_name"].to_s

          if repo["archived"]
            findings << finding("github_archived_repository", "low",
                                "#{full_name} is archived", full_name)
          end

          if repo["name"].to_s.match?(SENSITIVE_NAME)
            findings << finding("github_sensitive_repository_name", "low",
                                "#{full_name} has a sensitive-looking name", full_name)
          end

          findings
        end
      end

      def repo_security_findings(repo)
        findings = []
        full_name = repo["full_name"].to_s
        security = repo["security_and_analysis"]

        if security.is_a?(Hash)
          secret_scanning = security["secret_scanning"]
          if secret_scanning.is_a?(Hash) && secret_scanning["status"] != "enabled"
            findings << finding("github_secret_scanning_disabled", "low",
                                "Secret scanning is not enabled for #{full_name}", full_name)
          end

          push_protection = security["secret_scanning_push_protection"]
          if push_protection.is_a?(Hash) && push_protection["status"] != "enabled"
            findings << finding("github_push_protection_disabled", "low",
                                "Secret scanning push protection is not enabled for #{full_name}", full_name)
          end
        end

        findings.concat(repo_findings([repo]))
        findings
      end

      def get(path)
        response = @http.request(
          "#{API}#{path}",
          headers: headers,
          open_timeout: @timeout,
          read_timeout: @timeout
        )
        return [nil, nil] unless response

        [response.code.to_i, parse_json(response.body)]
      end

      def headers
        result = {
          "Accept" => "application/vnd.github+json",
          "User-Agent" => "Vexora",
          "X-GitHub-Api-Version" => "2022-11-28"
        }
        result["Authorization"] = "Bearer #{@token}" unless @token.empty?
        result
      end

      def parse_json(body)
        return nil if body.to_s.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def finding(type, severity, description, repository = nil)
        result = {
          type: type,
          category: "github",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
        result[:repository] = repository if repository
        result
      end

      def summarize(findings, repos)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          repositories: repos.size,
          findings: findings.size,
          by_severity: by_severity
        }
      end
    end
  end
end
