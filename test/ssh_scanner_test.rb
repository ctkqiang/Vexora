# frozen_string_literal: true

require_relative "test_helper"

class SshScannerTest < Minitest::Test
  def kexinit_payload(lists)
    payload = "\x14".b + ("\x00" * 16)
    lists.each do |list|
      value = Array(list).join(",").b
      payload << [value.bytesize].pack("N") + value
    end
    payload << "\x00".b + "\x00\x00\x00\x00".b
    payload
  end

  def ssh_packet(payload)
    padding_length = (8 - ((5 + payload.bytesize) % 8)) % 8
    padding_length = 8 if padding_length < 4
    packet_length = 1 + payload.bytesize + padding_length
    [packet_length, padding_length].pack("NC") + payload + ("\x00" * padding_length)
  end

  def with_ssh_server(banner, payload: nil)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]

    thread = Thread.new do
      client = server.accept
      client.write("#{banner}\r\n")
      if payload
        client.gets("\n")
        client.write(ssh_packet(payload))
      end
      sleep 0.05
      client.close
    rescue IOError, Errno::EPIPE, Errno::ECONNRESET
      nil
    end

    yield port
  ensure
    server&.close
    thread&.kill
  end

  def test_scanner_reads_banner_and_kexinit_and_flags_legacy_algorithms
    payload = kexinit_payload(
      [
        %w[curve25519-sha256 diffie-hellman-group14-sha1 diffie-hellman-group1-sha1],
        %w[ssh-ed25519 ssh-rsa ssh-dss],
        %w[aes128-cbc chacha20-poly1305@openssh.com],
        %w[aes256-gcm@openssh.com],
        %w[hmac-sha1 hmac-sha2-256],
        %w[hmac-sha2-512],
        %w[none zlib],
        %w[none],
        [],
        []
      ]
    )

    with_ssh_server("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", payload: payload) do |port|
      scan = Vexora::Ssh::Scanner.new("127.0.0.1", port: port, timeout: 2).scan

      assert_equal "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", scan[:banner]
      assert_equal "2.0", scan[:protocol]
      assert_equal "OpenSSH_8.9p1 Ubuntu-3", scan[:software]
      assert_includes scan[:kex_algorithms], "curve25519-sha256"
      assert_includes scan[:host_key_algorithms], "ssh-ed25519"
      assert_includes scan[:encryption_algorithms], "aes128-cbc"
      assert_includes scan[:encryption_algorithms], "aes256-gcm@openssh.com"
      assert_includes scan[:mac_algorithms], "hmac-sha1"

      types = scan[:findings].map { |finding| finding[:type] }
      assert_includes types, "ssh_banner_disclosed"
      assert_includes types, "weak_kex_algorithms"
      assert_includes types, "weak_cipher_algorithms"
      assert_includes types, "weak_mac_algorithms"
      assert_includes types, "weak_host_key_algorithms"
      weak_kex = scan[:findings].find { |finding| finding[:type] == "weak_kex_algorithms" }
      assert_equal "medium", weak_kex[:severity]
      assert_equal %w[diffie-hellman-group14-sha1 diffie-hellman-group1-sha1], weak_kex[:algorithms]
      assert_equal(["T1046", "T1592.002"], scan[:mitre].map { |technique| technique[:id] })
    end
  end

  def test_scanner_flags_ssh_protocol_v1
    with_ssh_server("SSH-1.5-OldServer") do |port|
      scan = Vexora::Ssh::Scanner.new("127.0.0.1", port: port, timeout: 2).scan

      assert_equal "1.5", scan[:protocol]
      finding = scan[:findings].find { |entry| entry[:type] == "ssh_protocol_v1" }
      refute_nil finding
      assert_equal "high", finding[:severity]
      assert_empty scan[:kex_algorithms]
    end
  end

  def test_scanner_reports_connection_failure
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close

    scan = Vexora::Ssh::Scanner.new("127.0.0.1", port: port, timeout: 0.5).scan

    assert_match(/SSH connection failed/, scan[:error])
  end

  def test_scanner_rejects_non_ssh_banner
    with_ssh_server("HTTP/1.1 400 Bad Request") do |port|
      scan = Vexora::Ssh::Scanner.new("127.0.0.1", port: port, timeout: 2).scan

      assert_match(/did not return an SSH banner/, scan[:error])
    end
  end
end
