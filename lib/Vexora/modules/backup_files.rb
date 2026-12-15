# frozen_string_literal: true

require "Vexora/modules/backup_files/scanner"

module Vexora
  module Modules
    # Backup and archive exposure module.
    class BackupFiles < Vexora::Module
      describe "backup_files",
               "Probe for exposed backup archives, database dumps, SQLite files and " \
               "editor/config backup copies of common web files.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::BackupFiles::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
