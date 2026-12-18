# frozen_string_literal: true

require_relative "test_helper"

class FirebaseScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Firebase::Scanner.new(url, **options)
  end

  def test_detects_firebase_config_with_raw_values_by_default
    body = <<~JS
      <html><script>
      const firebaseConfig = {
        apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv",
        authDomain: "demo-project.firebaseapp.com",
        databaseURL: "https://demo-project.firebaseio.com",
        projectId: "demo-project",
        storageBucket: "demo-project.appspot.com",
        messagingSenderId: "1234567890"
      };
      </script></html>
    JS

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      by_key = result[:findings].to_h { |finding| [finding[:key], finding[:value]] }

      assert result[:detected]
      assert_equal "demo-project", by_key["projectId"]
      assert_equal "demo-project.firebaseapp.com", by_key["authDomain"]
      assert_equal "AIzaSyA1234567890abcdefghijklmnopqrstuv", by_key["apiKey"]
      assert_equal(%w[T1078.004 T1530], result[:findings].first[:mitre].map { |m| m[:id] })
      assert_match(/verify/i, result[:note])
    end
  end

  def test_redacts_firebase_api_key_when_requested
    body = '<html><script>const firebaseConfig = { apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv" };</script></html>'

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url, redact: true).scan
      finding = result[:findings].find { |entry| entry[:key] == "apiKey" }

      assert finding[:value].include?("*")
      refute_equal "AIzaSyA1234567890abcdefghijklmnopqrstuv", finding[:value]
    end
  end

  def test_no_firebase_config
    FakeServer.serve("/" => { body: "<html>nothing</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:detected]
      assert_empty result[:findings]
    end
  end
end
