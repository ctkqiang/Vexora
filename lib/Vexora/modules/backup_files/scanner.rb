# frozen_string_literal: true

require "Vexora/http"
require "Vexora/soft404"

module Vexora
  module BackupFiles
    # Probes a curated list of backup archives, database dumps and backup
    # copies of common configuration files. A random-path baseline suppresses
    # soft-404 catch-all responses.
    class Scanner
      MITRE = %w[T1595.003 T1552.001 T1213].freeze

      PATHS = {
        "/backup.zip" => "backup_archive",
        "/backup.tar.gz" => "backup_archive",
        "/backup.tar" => "backup_archive",
        "/backup.rar" => "backup_archive",
        "/backup.7z" => "backup_archive",
        "/site.zip" => "backup_archive",
        "/www.zip" => "backup_archive",
        "/website.zip" => "backup_archive",
        "/source.zip" => "backup_archive",
        "/app.zip" => "backup_archive",
        "/backup.sql" => "database_dump",
        "/backup.sql.gz" => "database_dump",
        "/dump.sql" => "database_dump",
        "/database.sql" => "database_dump",
        "/db.sql" => "database_dump",
        "/db_backup.sql" => "database_dump",
        "/export.sql" => "database_dump",
        "/data.sql" => "database_dump",
        "/db.sqlite" => "database_file",
        "/database.sqlite" => "database_file",
        "/index.php.bak" => "backup_file",
        "/index.php~" => "backup_file",
        "/index.php.old" => "backup_file",
        "/index.html.bak" => "backup_file",
        "/config.php.bak" => "backup_file",
        "/config.php~" => "backup_file",
        "/config.php.old" => "backup_file",
        "/config.bak" => "backup_file",
        "/config.old" => "backup_file",
        "/web.config.bak" => "backup_file",
        "/wp-config.php.bak" => "backup_file",
        "/wp-config.php~" => "backup_file",
        "/wp-config.php.old" => "backup_file",
        "/.env.bak" => "backup_file",
        "/.env.old" => "backup_file",
        "/.env.backup" => "backup_file",
        "/package.json.bak" => "backup_file",
        "/docker-compose.yml.bak" => "backup_file"
      }.freeze

      EXPOSED_STATUSES = [200].freeze
      PROTECTED_STATUSES = [401, 403].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        baseline = Vexora::Soft404.baseline(@http, @base, @timeout)
        findings = PATHS.map { |path, kind| probe(path, kind, baseline) }.compact
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          url: @base,
          soft404: !baseline.nil?,
          probed: PATHS.size,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Backup file probe failed: #{e.message}" }
      end

      private

      def probe(path, kind, baseline)
        target = Vexora::HTTP.join(@base, path)
        return nil unless target

        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response

        status = response.code.to_i
        return nil unless EXPOSED_STATUSES.include?(status) || PROTECTED_STATUSES.include?(status)
        return nil if Vexora::Soft404.soft?(response, baseline, path)

        finding(path, kind, status, response)
      end

      def finding(path, kind, status, response)
        exposed = EXPOSED_STATUSES.include?(status)
        {
          type: kind,
          category: "backup_files",
          severity: exposed ? "high" : "medium",
          path: path,
          status: status,
          bytes: response.body.to_s.bytesize,
          content_type: response["content-type"],
          description: if exposed
                         "Exposed #{kind.tr("_", " ")} at #{path}"
                       else
                         "Backup file exists but is protected at #{path}"
                       end,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
