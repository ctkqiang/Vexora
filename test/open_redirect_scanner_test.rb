# frozen_string_literal: true

require "uri"

require_relative "test_helper"

class OpenRedirectScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::OpenRedirect::Scanner.new(url, **options)
  end

  def test_flags_a_reflected_redirect_parameter
    canary = Vexora::OpenRedirect::Scanner::CANARY
    target = "/?url=#{URI.encode_www_form_component(canary)}"
    routes = { target => { status: 302, body: "", headers: { "Location" => canary } } }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan

      assert result[:vulnerable]
      assert_equal "url", result[:findings].first[:parameter]
    end
  end

  def test_not_vulnerable_when_nothing_reflects
    FakeServer.serve("/" => { status: 302, body: "", headers: { "Location" => "/home" } }) do |server|
      result = scanner(server.url).scan

      refute result[:vulnerable]
      assert_empty result[:findings]
    end
  end
end
