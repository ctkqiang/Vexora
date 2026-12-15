# frozen_string_literal: true

require_relative "test_helper"

class ExposedServicesScannerTest < Minitest::Test
  def test_fingerprints_exposed_admin_interface_on_custom_port
    FakeServer.serve("/" => { body: "<html><head><title>Grafana</title></head></html>" }) do |server|
      port = URI.parse(server.url).port
      scan = Vexora::ExposedServices::Scanner.new("127.0.0.1", ports: [port], timeout: 1).scan

      assert_equal 1, scan[:ports_scanned]
      assert_equal 1, scan[:open_port_count]
      service = scan[:services].first
      assert_equal port, service[:port]
      assert_equal "Grafana", service[:service]
      assert_equal 200, service[:http_status]
      assert_equal "Grafana", service[:title]

      finding = scan[:findings].first
      assert_equal "admin_service_exposed", finding[:type]
      assert_equal "medium", finding[:severity]
      assert_equal(["T1046"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_flags_unauthenticated_redis
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      client = server.accept
      client.readpartial(32)
      client.write("+PONG\r\n")
      client.close
    rescue IOError, Errno::EPIPE, Errno::ECONNRESET
      nil
    end

    services = { port => { service: "redis", protocol: :redis } }
    scan = Vexora::ExposedServices::Scanner.new("127.0.0.1", ports: [port], timeout: 1,
                                                             services: services).scan

    assert_equal 1, scan[:open_port_count]
    service = scan[:services].first
    assert_equal "Redis", service[:service]
    assert service[:unauth]
    finding = scan[:findings].first
    assert_equal "redis_unauthenticated", finding[:type]
    assert_equal "high", finding[:severity]
  ensure
    thread&.kill
    server&.close
  end

  def test_reports_generic_open_http_port_as_low
    FakeServer.serve("/" => { body: "<html><head><title>Hello</title></head></html>" }) do |server|
      port = URI.parse(server.url).port
      scan = Vexora::ExposedServices::Scanner.new("127.0.0.1", ports: [port], timeout: 1).scan

      assert_equal "http", scan[:services].first[:service]
      finding = scan[:findings].first
      assert_equal "service_port_open", finding[:type]
      assert_equal "low", finding[:severity]
    end
  end

  def test_closed_port_is_not_reported
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close

    scan = Vexora::ExposedServices::Scanner.new("127.0.0.1", ports: [port], timeout: 0.2).scan

    assert_equal 0, scan[:open_port_count]
    assert_empty scan[:services]
    assert_empty scan[:findings]
  end
end
