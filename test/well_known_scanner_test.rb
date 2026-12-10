# frozen_string_literal: true

require_relative "test_helper"

class WellKnownScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::WellKnown::Scanner.new(url, **options)
  end

  def test_reports_reachable_well_known_documents
    routes = { "/.well-known/security.txt" => { body: "Contact: mailto:security@example.com" } }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:findings].size
      finding = result[:findings].first
      assert_equal "security_txt", finding[:type]
      assert_equal 200, finding[:status]
    end
  end

  def test_probes_every_document
    FakeServer.serve("/" => { body: "" }) do |server|
      result = scanner(server.url).scan

      assert_equal Vexora::WellKnown::Scanner::PATHS.size, result[:probed]
      assert_empty result[:findings]
    end
  end
end
