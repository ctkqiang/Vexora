# frozen_string_literal: true

require_relative "test_helper"

class SecretsScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Secrets::Scanner.new(url, **options)
  end

  def normalized(scanner)
    scanner.instance_variable_get(:@url)
  end

  def test_normalize_url_adds_https_when_missing
    assert_equal "https://example.com", normalized(scanner("example.com"))
    assert_equal "http://example.com", normalized(scanner("http://example.com"))
  end

  def test_redact_masks_short_values_fully
    subject = scanner("example.com")

    assert_equal "***", subject.send(:redact, "abc")
    assert_equal "********", subject.send(:redact, "12345678")
  end

  def test_redact_keeps_the_edges
    subject = scanner("example.com")

    assert_equal "AKIA#{"*" * 14}LE", subject.send(:redact, "AKIAIOSFODNN7EXAMPLE")
  end

  def test_detects_raw_values_across_page_and_same_origin_script
    page = "<html>\n<body>\n<p>AKIAIOSFODNN7EXAMPLE</p>\n" \
           "<script src=\"/app.js\"></script>\n</body></html>"
    script = "<script>\nvar t = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\";\n</script>"

    FakeServer.serve("/" => { body: page }, "/app.js" => { body: script }) do |server|
      result = scanner(server.url).scan

      assert result[:secrets_found]
      assert_equal 200, result[:status_code]
      assert_equal 2, result[:scanned_sources].size
      assert_equal({ "aws_access_key_id" => 1, "github_token" => 1 }, result[:summary][:by_type])

      aws = result[:findings].find { |f| f[:type] == "aws_access_key_id" }
      assert_equal "AKIAIOSFODNN7EXAMPLE", aws[:value]
      assert_equal "cloud", aws[:category]
      assert_equal "high", aws[:confidence]
      assert_equal(%w[T1552.001 T1078.004], aws[:mitre].map { |m| m[:id] })
      assert_equal 3, aws[:occurrences].first[:line]
      assert_equal server.url, aws[:occurrences].first[:source]

      github = result[:findings].find { |f| f[:type] == "github_token" }
      assert_equal "ghp_abcdefghijklmnopqrstuvwxyz0123456789", github[:value]
      assert_equal 2, github[:occurrences].first[:line]
      assert_equal server.url("/app.js"), github[:occurrences].first[:source]
    end
  end

  def test_redacts_values_when_requested
    body = "AKIAIOSFODNN7EXAMPLE ghp_abcdefghijklmnopqrstuvwxyz0123456789"

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url, redact: true).scan
      by_type = result[:findings].to_h { |finding| [finding[:type], finding[:value]] }

      assert_equal "AKIA#{"*" * 14}LE", by_type["aws_access_key_id"]
      assert by_type["github_token"].end_with?("89")
      assert_includes by_type["github_token"], "*"
    end
  end

  def test_summary_groups_by_category
    body = "AKIAIOSFODNN7EXAMPLE sk_live_abcdefghijklmnop1234"

    FakeServer.serve("/" => { body: body }) do |server|
      summary = scanner(server.url).scan[:summary]

      assert_equal 2, summary[:total]
      assert_equal({ "cloud" => 1, "payment" => 1 }, summary[:by_category])
    end
  end

  def test_detects_a_private_key_block
    FakeServer.serve("/" => { body: "-----BEGIN RSA PRIVATE KEY-----\nMIIE" }) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:summary][:by_type]["private_key_block"]
      finding = result[:findings].first
      assert_equal(%w[T1552.004], finding[:mitre].map { |m| m[:id] })
    end
  end

  def test_only_fetches_same_origin_scripts
    routes = {}

    FakeServer.serve(routes) do |server|
      routes["/"] = {
        body: "<html><script src=\"/local.js\"></script>" \
              "<script src=\"#{server.url("/remote.js", host: "localhost")}\"></script></html>"
      }
      routes["/local.js"] = { body: "var local = 1;" }
      routes["/remote.js"] = { body: "var remote = 1;" }

      result = scanner(server.url).scan

      assert_includes result[:scanned_sources], server.url("/local.js")
      assert_includes server.requests, "/local.js"
      refute_includes server.requests, "/remote.js"
    end
  end

  def test_scan_scripts_false_skips_scripts
    routes = {}

    FakeServer.serve(routes) do |server|
      routes["/"] = { body: "<html><script src=\"/app.js\"></script></html>" }
      routes["/app.js"] = { body: "var x = 1;" }

      result = scanner(server.url, scan_scripts: false).scan

      assert_equal [server.url], result[:scanned_sources]
      refute_includes server.requests, "/app.js"
    end
  end

  def test_max_scripts_caps_the_number_of_scripts
    routes = {}

    FakeServer.serve(routes) do |server|
      routes["/"] = {
        body: "<html><script src=\"/a.js\"></script>" \
              "<script src=\"/b.js\"></script><script src=\"/c.js\"></script></html>"
      }
      %w[/a.js /b.js /c.js].each { |path| routes[path] = { body: "var x = 1;" } }

      result = scanner(server.url, max_scripts: 2).scan

      assert_equal 3, result[:scanned_sources].size
      assert_equal(2, server.requests.count { |request| request.end_with?(".js") })
    end
  end

  def test_follows_redirects
    routes = {
      "/" => { status: 302, headers: { "Location" => "/home" }, body: "" },
      "/home" => { body: "AKIAIOSFODNN7EXAMPLE" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert_equal 200, result[:status_code]
      assert_equal server.url("/home"), result[:scanned_sources].first
      assert result[:secrets_found]
    end
  end

  def test_too_many_redirects
    routes = { "/" => { status: 302, headers: { "Location" => "/" }, body: "" } }

    FakeServer.serve(routes) do |server|
      result = nil
      _out, err = capture_io { result = scanner(server.url, max_redirects: 1).scan }

      assert_equal "Failed to retrieve page", result[:error]
      assert_match(/Too many redirects/, err)
    end
  end

  def test_fetch_failure_returns_an_error_hash
    server = FakeServer.new("/" => { body: "x" })
    url = server.url
    server.stop

    result = nil
    _out, err = capture_io { result = scanner(url).scan }

    assert_equal url, result[:url]
    assert_equal "Failed to retrieve page", result[:error]
    assert_nil result[:secrets_found]
    assert_match(/HTTP request failed/, err)
  end
end
