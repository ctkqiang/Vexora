# frozen_string_literal: true

require_relative "test_helper"

class PostmessageScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Postmessage::Scanner.new(url, **options)
  end

  def test_flags_a_listener_without_an_origin_check_and_a_wildcard_target
    body = <<~HTML
      <html><body><script>
        window.addEventListener("message", function (event) {
          document.body.innerHTML = event.data;
        });
        window.parent.postMessage({ ready: true }, "*");
      </script></body></html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert_equal 1, result[:listeners]
      assert_equal 0, result[:origin_checked]
      assert_equal 1, result[:wildcard_targets]
      assert_includes types, "message_listener_without_origin_check"
      assert_includes types, "postmessage_wildcard_target"
    end
  end

  def test_accepts_a_listener_that_checks_event_origin
    body = <<~HTML
      <html><body><script>
        window.addEventListener("message", function (event) {
          if (event.origin !== "https://trusted.example") { return; }
          handle(event.data);
        });
      </script></body></html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:listeners]
      assert_equal 1, result[:origin_checked]
      assert_empty result[:findings]
    end
  end

  def test_detects_a_named_handler_with_an_origin_check
    body = <<~HTML
      <html><body><script>
        window.addEventListener("message", handleMessage);
        function handleMessage(event) {
          if (event.origin !== "https://trusted.example") return;
          handle(event.data);
        }
      </script></body></html>
    HTML

    FakeServer.serve("/" => { body: body }) do |server|
      result = scanner(server.url).scan

      assert_equal 1, result[:origin_checked]
      assert_empty result[:findings]
    end
  end

  def test_scans_same_origin_scripts
    routes = {
      "/" => { body: '<html><script src="/app.js"></script></html>' },
      "/app.js" => {
        body: "window.onmessage = function (event) { handle(event.data); };"
      }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      finding = result[:findings].first

      assert_equal 1, result[:listeners]
      assert_equal server.url("/app.js"), finding[:source]
      assert_equal "message_listener_without_origin_check", finding[:type]
    end
  end
end
