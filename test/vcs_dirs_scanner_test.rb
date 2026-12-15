# frozen_string_literal: true

require_relative "test_helper"

class VcsDirsScannerTest < Minitest::Test
  def test_flags_exposed_and_protected_vcs_metadata
    routes = {
      "/.svn/entries" => { body: "10\n" },
      "/.hg/requires" => { body: "revlogv1\n" },
      "/CVS/Entries" => { status: 403, body: "forbidden" }
    }

    FakeServer.serve(routes) do |server|
      scan = Vexora::VcsDirs::Scanner.new(server.url, timeout: 2).scan

      assert_equal Vexora::VcsDirs::Scanner::PATHS.size, scan[:probed]
      by_path = scan[:findings].each_with_object({}) { |finding, acc| acc[finding[:path]] = finding }
      assert_equal "high", by_path["/.svn/entries"][:severity]
      assert_equal "svn_repository", by_path["/.svn/entries"][:vcs]
      assert_equal "vcs_metadata_exposed", by_path["/.svn/entries"][:type]
      assert_equal "high", by_path["/.hg/requires"][:severity]
      assert_equal "medium", by_path["/CVS/Entries"][:severity]
      assert_equal "vcs_metadata_protected", by_path["/CVS/Entries"][:type]
      assert_equal(["T1595.003", "T1552.001", "T1213"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_soft_404_responses_are_suppressed
    http = StubHTTP.new do |request|
      if request[:url].end_with?("/.hg/requires")
        StubHTTP::Response.new(200, "revlogv1")
      else
        StubHTTP::Response.new(200, "soft 404 page")
      end
    end

    scan = Vexora::VcsDirs::Scanner.new("https://example.com", http: http, timeout: 2).scan

    assert scan[:soft404]
    assert_equal(["/.hg/requires"], scan[:findings].map { |finding| finding[:path] })
  end
end
