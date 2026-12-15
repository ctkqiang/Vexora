# frozen_string_literal: true

require_relative "test_helper"

class SsdpScannerTest < Minitest::Test
  def with_udp_responder(builder)
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    port = server.addr[1]

    thread = Thread.new do
      loop do
        _data, addr = server.recvfrom(65_535)
        server.send(builder.call(port), 0, addr[3], addr[1])
      end
    rescue IOError, Errno::EBADF
      nil
    end

    yield port
  ensure
    server&.close
    thread&.kill
  end

  def test_scanner_discovers_internet_gateway_and_fetches_description
    xml = <<~XML
      <root>
        <device>
          <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
          <friendlyName>Test &amp; Router</friendlyName>
          <manufacturer>Acme</manufacturer>
          <modelName>X1</modelName>
          <modelNumber>v2</modelNumber>
          <firmwareVersion>1.0.7</firmwareVersion>
          <serialNumber>SN-123</serialNumber>
          <UDN>uuid:router-1</UDN>
        </device>
      </root>
    XML

    with_udp_responder(->(port) { build_response(port: port) }) do |port|
      http = StubHTTP.new { |_req| StubHTTP::Response.new(200, xml) }
      scan = Vexora::Ssdp::Scanner.new("127.0.0.1", port: port, timeout: 0.2, http: http).scan

      assert scan[:responded]
      assert_equal 1, scan[:device_count]
      device = scan[:devices].first
      assert_equal "urn:schemas-upnp-org:device:InternetGatewayDevice:1", device[:st]
      assert_equal "Test & Router", device[:description][:friendly_name]
      assert_equal "Acme", device[:description][:manufacturer]
      assert_equal "X1", device[:description][:model_name]
      assert_includes scan[:findings].map { |finding| finding[:type] }, "upnp_internet_gateway"
      assert_equal "medium", scan[:findings].first[:severity]
      assert_equal(["T1046"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_scanner_flags_non_gateway_upnp_device
    response_builder = lambda do |_port|
      build_response(port: 9_999, service_type: "urn:schemas-upnp-org:device:MediaServer:1")
    end

    with_udp_responder(response_builder) do |port|
      http = StubHTTP.new { |_req| nil }
      scan = Vexora::Ssdp::Scanner.new("127.0.0.1", port: port, timeout: 0.2, http: http).scan

      assert_equal 1, scan[:device_count]
      assert_nil scan[:devices].first[:description]
      assert_includes scan[:findings].map { |finding| finding[:type] }, "upnp_device_exposed"
      assert_equal "low", scan[:findings].first[:severity]
    end
  end

  def test_scanner_returns_empty_result_when_nothing_responds
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    port = server.addr[1]

    scan = Vexora::Ssdp::Scanner.new("127.0.0.1", port: port, timeout: 0.1).scan

    refute scan[:responded]
    assert_empty scan[:devices]
    assert_empty scan[:findings]
  ensure
    server&.close
  end

  private

  def build_response(port: 1, service_type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1")
    [
      "HTTP/1.1 200 OK",
      "CACHE-CONTROL: max-age=120",
      "LOCATION: http://127.0.0.1:#{port}/desc.xml",
      "SERVER: Linux/5.0 UPnP/1.1 MiniUPnPd/2.1",
      "ST: #{service_type}",
      "USN: uuid:1234::#{service_type}",
      "",
      ""
    ].join("\r\n")
  end
end
