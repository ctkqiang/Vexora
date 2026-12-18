# frozen_string_literal: true

require "Vexora/http"
require "Vexora/probe"

module Vexora
  module DotGit
    # Detects an exposed /.git/ directory and reports the artefacts that leak
    # source code, refs and remote URLs (credentials are optionally redacted).
    class Scanner
      MITRE = %w[T1552.001 T1213].freeze

      ARTIFACTS = {
        "/.git/HEAD" => :head,
        "/.git/config" => :config,
        "/.git/index" => :index,
        "/.git/packed-refs" => :packed_refs,
        "/.git/logs/HEAD" => :logs,
        "/.git/COMMIT_EDITMSG" => :commit_message,
        "/.git/description" => :description
      }.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10, redact: false)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @redact = redact
      end

      def scan
        results = Vexora::Probe.paths(@base, ARTIFACTS.keys, http: @http, timeout: @timeout, statuses: [200])
        found = results.each_with_object({}) { |result, acc| acc[ARTIFACTS[result[:path]]] = result[:body].to_s }

        exposed = git_head?(found[:head])

        {
          url: @base,
          exposed: exposed,
          cloneable: exposed && found.key?(:index),
          artifacts: exposed ? found.keys.map(&:to_s) : [],
          remotes: exposed ? exposed_remotes(found[:config]) : [],
          findings: exposed ? findings(found) : [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      private

      def git_head?(body)
        return false if body.nil?

        body.match?(%r{\Aref:\s+refs/}) || body.match?(/\A[0-9a-f]{40}\s*\z/)
      end

      def exposed_remotes(config)
        return [] unless config

        urls = config.scan(/url\s*=\s*(\S+)/).flatten
        @redact ? urls.map { |url| redact(url) } : urls
      end

      # Strips any userinfo (credentials) embedded in a remote URL.
      def redact(url)
        url.sub(%r{//[^/@\s]+@}, "//[redacted]@")
      end

      def findings(found)
        results = [
          finding("git_directory_exposed", "high",
                  "The /.git/ directory is publicly readable, exposing the repository"),
          entry(found, :config, "git_config_exposed", "high",
                "The Git configuration (including remote URLs) is readable"),
          entry(found, :index, "git_index_exposed", "high",
                "The Git index is readable, so the repository can likely be cloned"),
          entry(found, :logs, "git_logs_exposed", "medium",
                "The Git reflog is readable, revealing recent commits and authors"),
          entry(found, :packed_refs, "git_refs_exposed", "low",
                "Git refs are readable, revealing branches and tags")
        ]

        results.compact
      end

      def entry(found, key, type, severity, description)
        return nil unless found.key?(key)

        finding(type, severity, description)
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "dot_git",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
