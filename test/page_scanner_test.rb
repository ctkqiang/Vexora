# frozen_string_literal: true

require_relative "test_helper"

class PageScannerTest < Minitest::Test
  # A tiny scanner that records what the base class hands it.
  class Recorder < ReconTool::PageScanner
    attr_reader :received

    def analyze(response, resources)
      @received = { status: response.code.to_i, resources: resources }
      { url: @url, resources: resources.size }
    end
  end

  def test_fetches_the_page_and_its_scripts
    routes = {
      "/" => { body: "<html><script src=\"/app.js\"></script></html>" },
      "/app.js" => { body: "var x = 1;" }
    }

    FakeServer.serve(routes) do |server|
      scanner = Recorder.new(server.url)
      result = scanner.scan

      assert_equal 200, scanner.received[:status]
      assert_equal 2, result[:resources]
      assert_equal server.url("/app.js"), scanner.received[:resources].last[:url]
    end
  end

  def test_scan_scripts_false_skips_linked_scripts
    routes = {
      "/" => { body: "<html><script src=\"/app.js\"></script></html>" },
      "/app.js" => { body: "var x = 1;" }
    }

    FakeServer.serve(routes) do |server|
      scanner = Recorder.new(server.url, scan_scripts: false)
      scanner.scan

      assert_equal 1, scanner.received[:resources].size
      refute_includes server.requests, "/app.js"
    end
  end

  def test_fetch_failure_returns_an_error_hash
    server = FakeServer.new("/" => { body: "x" })
    url = server.url
    server.stop

    result = nil
    _out, err = capture_io { result = Recorder.new(url).scan }

    assert_equal "Failed to retrieve page", result[:error]
    assert_match(/HTTP request failed/, err)
  end

  def test_analyze_must_be_implemented
    assert_raises(NotImplementedError) do
      ReconTool::PageScanner.new("https://example.com").send(:analyze, nil, [])
    end
  end
end
