# frozen_string_literal: true

require_relative "test_helper"

class MdnsScannerTest < Minitest::Test
  Packet = Vexora::Mdns::Packet

  def encode_record(name:, type:, rdata:, ttl: 120)
    Packet.encode_name(name) +
      [Packet::TYPES.fetch(type), 1, ttl, rdata.bytesize].pack("n2Nn") +
      rdata
  end

  def encode_response(records, id: 0x1234)
    header = [id, 0x8400, 0, records.size, 0, 0].pack("n6")
    header + records.map { |record| encode_record(**record) }.join
  end

  def srv_rdata(target, port)
    [0, 0, port].pack("n3") + Packet.encode_name(target)
  end

  def txt_rdata(strings)
    strings.map { |string| [string.bytesize].pack("C") + string }.join
  end

  def test_packet_decodes_compressed_names_and_records
    question_name = Packet.encode_name("_ssh._tcp.local")
    record = [0xc00c].pack("n") +
             [Packet::TYPES["PTR"], 1, 120, Packet.encode_name("files._ssh._tcp.local").bytesize].pack("n2Nn") +
             Packet.encode_name("files._ssh._tcp.local")
    message = [0x1234, 0x8400, 1, 1, 0, 0].pack("n6") + question_name + [12, 1].pack("n2") + record

    decoded = Packet.decode(message)

    assert_equal "_ssh._tcp.local", decoded[:questions].first[:name]
    assert_equal "PTR", decoded[:records].first[:type]
    assert_equal "_ssh._tcp.local", decoded[:records].first[:name]
    assert_equal "files._ssh._tcp.local", decoded[:records].first[:data]
  end

  def test_scanner_discovers_service_types_and_resolves_instances
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    port = server.addr[1]

    thread = Thread.new do
      loop do
        data, addr = server.recvfrom(65_535)
        question = Packet.decode(data)[:questions].first
        next unless question

        qname = question[:name]
        response =
          if qname == "_services._dns-sd._udp.local"
            encode_response([{ name: qname, type: "PTR", rdata: Packet.encode_name("_ssh._tcp.local") }])
          elsif qname == "_ssh._tcp.local"
            encode_response(
              [
                { name: qname, type: "PTR", rdata: Packet.encode_name("files._ssh._tcp.local") },
                { name: "files._ssh._tcp.local", type: "SRV", rdata: srv_rdata("host.local", 22) },
                { name: "files._ssh._tcp.local", type: "TXT", rdata: txt_rdata(["path=/", "u=admin"]) },
                { name: "host.local", type: "A", rdata: [192, 168, 1, 10].pack("C4") }
              ]
            )
          end
        server.send(response, 0, addr[3], addr[1]) if response
      end
    rescue IOError, Errno::EBADF
      nil
    end

    scan = Vexora::Mdns::Scanner.new("127.0.0.1", port: port, timeout: 0.2).scan

    assert scan[:responded]
    assert_equal ["_ssh._tcp.local"], scan[:service_types]
    assert_equal 1, scan[:service_count]
    service = scan[:services].first
    assert_equal "_ssh._tcp.local", service[:type]
    assert_equal "files._ssh._tcp.local", service[:instance]
    assert_equal "host.local", service[:host]
    assert_equal 22, service[:port]
    assert_equal ["192.168.1.10"], service[:addresses]
    assert_equal({ "path" => "/", "u" => "admin" }, service[:txt])
    assert_includes scan[:findings].map { |finding| finding[:type] }, "mdns_sensitive_service"
    assert_equal ["T1016", "T1046"], scan[:mitre].map { |technique| technique[:id] }
  ensure
    server&.close
    thread&.kill
  end

  def test_scanner_returns_empty_result_when_nothing_responds
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    port = server.addr[1]

    scan = Vexora::Mdns::Scanner.new("127.0.0.1", port: port, timeout: 0.1).scan

    refute scan[:responded]
    assert_empty scan[:service_types]
    assert_empty scan[:services]
    assert_empty scan[:findings]
  ensure
    server&.close
  end
end
