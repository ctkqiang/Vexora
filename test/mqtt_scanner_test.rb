# frozen_string_literal: true

require_relative "test_helper"

class MqttScannerTest < Minitest::Test
  def with_broker(reply)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    received = []

    thread = Thread.new do
      client = server.accept
      header = client.read(1)
      remaining = 0
      multiplier = 1
      loop do
        byte = client.read(1)
        break unless byte

        value = byte.getbyte(0)
        remaining += (value & 0x7f) * multiplier
        break if (value & 0x80).zero?

        multiplier *= 128
      end
      body = client.read(remaining).to_s
      received << [header, body]
      if reply
        client.write(reply)
        sleep 0.05
      else
        sleep 0.5
      end
      client.close
    rescue IOError, Errno::EPIPE, Errno::ECONNRESET
      nil
    end

    yield port, received
  ensure
    server&.close
    thread&.kill
  end

  def test_anonymous_connect_is_flagged
    with_broker("\x20\x02\x00\x00".b) do |port, received|
      scan = Vexora::Mqtt::Scanner.new("127.0.0.1", port: port, timeout: 1).scan

      assert scan[:accepted]
      assert_equal 0, scan[:return_code]
      assert_equal "Connection Accepted", scan[:return_message]
      assert_equal(["mqtt_anonymous_access"], scan[:findings].map { |finding| finding[:type] })
      assert_equal "high", scan[:findings].first[:severity]
      assert_equal(["T1046", "T1592.002"], scan[:mitre].map { |technique| technique[:id] })

      header, body = received.first
      assert_equal 0x10, header.getbyte(0)
      assert body.start_with?("\x00\x04MQTT\x04\x02".b)
      assert_includes body, "vexora-"
    end
  end

  def test_not_authorized_response_is_not_flagged
    with_broker("\x20\x02\x00\x05".b) do |port, _received|
      scan = Vexora::Mqtt::Scanner.new("127.0.0.1", port: port, timeout: 1).scan

      refute scan[:accepted]
      assert_equal 5, scan[:return_code]
      assert_equal "Not Authorized", scan[:return_message]
      assert_empty scan[:findings]
    end
  end

  def test_unexpected_packet_is_reported_as_error
    with_broker("\x30\x02\x00\x00".b) do |port, _received|
      scan = Vexora::Mqtt::Scanner.new("127.0.0.1", port: port, timeout: 1).scan

      assert_match(/Unexpected MQTT response header/, scan[:error])
    end
  end

  def test_timeout_is_reported_as_error
    with_broker(nil) do |port, _received|
      scan = Vexora::Mqtt::Scanner.new("127.0.0.1", port: port, timeout: 0.2).scan

      assert_match(/timed out/, scan[:error])
    end
  end

  def test_connection_failure_is_reported_as_error
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close

    scan = Vexora::Mqtt::Scanner.new("127.0.0.1", port: port, timeout: 0.5).scan

    assert_match(/MQTT connection failed/, scan[:error])
  end
end
