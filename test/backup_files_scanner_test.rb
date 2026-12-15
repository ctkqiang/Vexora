# frozen_string_literal: true

require_relative "test_helper"

class BackupFilesScannerTest < Minitest::Test
  def test_flags_exposed_backups_and_protected_files
    routes = {
      "/backup.zip" => { body: "PK-fake-zip" },
      "/dump.sql" => { body: "INSERT INTO users VALUES (1);" },
      "/config.php.bak" => { status: 403, body: "forbidden" },
      "/.env.bak" => { body: "DB_PASSWORD=secret" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::BackupFiles::Scanner.new(server.url, timeout: 2).scan

      assert_equal Vexora::BackupFiles::Scanner::PATHS.size, scan[:probed]
      by_path = scan[:findings].each_with_object({}) { |finding, acc| acc[finding[:path]] = finding }
      assert_equal "high", by_path["/backup.zip"][:severity]
      assert_equal "backup_archive", by_path["/backup.zip"][:type]
      assert_equal "high", by_path["/dump.sql"][:severity]
      assert_equal "database_dump", by_path["/dump.sql"][:type]
      assert_equal "high", by_path["/.env.bak"][:severity]
      assert_equal "backup_file", by_path["/.env.bak"][:type]
      assert_equal "medium", by_path["/config.php.bak"][:severity]
      assert_equal(["T1595.003", "T1552.001", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_soft_404_responses_are_suppressed
    http = StubHTTP.new do |request|
      if request[:url].end_with?("/dump.sql")
        StubHTTP::Response.new(200, "INSERT INTO users VALUES (1);")
      else
        StubHTTP::Response.new(200, "soft 404 page")
      end
    end

    scan = Vexora::BackupFiles::Scanner.new("https://example.com", http: http, timeout: 2).scan

    assert scan[:soft404]
    assert_equal(["/dump.sql"], scan[:findings].map { |finding| finding[:path] })
  end
end
