# frozen_string_literal: true

require "securerandom"
require "uri"

require "ReconTool/http"

module ReconTool
  module SensitivePaths
    # Probes a fixed list of sensitive paths and reports the ones that are
    # reachable. A random-path baseline is used to detect soft-404 responses.
    class Scanner
      MITRE = %w[T1595.002 T1552.001].freeze

      PATHS = {
        "/.git/config" => "git_repository",
        "/.git/HEAD" => "git_repository",
        "/.svn/entries" => "svn_repository",
        "/.env" => "environment_file",
        "/.env.local" => "environment_file",
        "/.env.production" => "environment_file",
        "/.DS_Store" => "ds_store",
        "/.htaccess" => "htaccess",
        "/web.config" => "web_config",
        "/config.php.bak" => "backup_file",
        "/backup.zip" => "backup_file",
        "/backup.sql" => "backup_file",
        "/Dockerfile" => "dockerfile",
        "/docker-compose.yml" => "compose_file",
        "/package.json" => "package_json",
        "/composer.json" => "composer_json",
        "/server-status" => "server_status",
        "/server-info" => "server_info",
        "/phpinfo.php" => "phpinfo",
        "/.well-known/security.txt" => "security_txt",
        "/actuator" => "spring_actuator",
        "/actuator/health" => "spring_actuator",
        "/wp-json" => "wordpress_api",
        "/wp-login.php" => "wordpress_login",
        "/.aws/credentials" => "aws_credentials",
        "/.ssh/id_rsa" => "ssh_private_key",
        "/id_rsa" => "ssh_private_key"
      }.freeze

      EXPOSED_STATUSES = [200].freeze
      PROTECTED_STATUSES = [401, 403].freeze

      def initialize(url, timeout: 10)
        @url = ReconTool::HTTP.normalize(url)
        @timeout = timeout
      end

      def scan
        base = ReconTool::HTTP.request(@url, open_timeout: @timeout, read_timeout: @timeout)
        return { url: @url, error: "Failed to retrieve page" } unless base

        soft404 = soft404_probe
        findings = PATHS.map { |path, kind| probe(path, kind, soft404) }.compact

        {
          url: @url,
          soft404: !soft404.nil?,
          probed: PATHS.size,
          findings: findings
        }
      end

      private

      def soft404_probe
        response = ReconTool::HTTP.request(
          ReconTool::HTTP.join(@url, "/#{SecureRandom.hex(8)}"),
          open_timeout: @timeout, read_timeout: @timeout
        )
        return nil unless response && response.code.to_i == 200

        response.body.to_s.bytesize
      end

      def probe(path, kind, soft404)
        target = ReconTool::HTTP.join(@url, path)
        return nil unless target

        response = ReconTool::HTTP.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response

        status = response.code.to_i
        return nil unless EXPOSED_STATUSES.include?(status) || PROTECTED_STATUSES.include?(status)
        return nil if soft404 && EXPOSED_STATUSES.include?(status) && response.body.to_s.bytesize == soft404

        finding(path, kind, status, response)
      end

      def finding(path, kind, status, response)
        {
          type: kind,
          category: "sensitive_paths",
          severity: EXPOSED_STATUSES.include?(status) ? "high" : "medium",
          path: path,
          status: status,
          bytes: response.body.to_s.bytesize,
          description: status == 200 ? "Path is publicly reachable" : "Path exists but is protected",
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
