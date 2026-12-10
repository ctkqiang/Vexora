# frozen_string_literal: true

require_relative "test_helper"

class HostHeaderScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::HostHeader::Scanner.new(url, **options)
  end

  def test_flags_reflected_host_headers
    body = "canary host: #{Vexora::HostHeader::Scanner::CANARY}"

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan

      assert result[:vulnerable]
      assert_equal Vexora::HostHeader::Scanner::HEADERS.size, result[:findings].size
    end
  end

  def test_not_vulnerable_without_reflection
    FakeServer.serve("/" => { body: "<html>hello</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:vulnerable]
      assert_empty result[:findings]
    end
  end
end
