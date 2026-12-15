# frozen_string_literal: true

require "socket"
require "timeout"
require "uri"

require "Vexora/http"
require "Vexora/version"

module Vexora
  module Ssh
    # Connects to an SSH server, reads its banner and KEXINIT algorithm lists,
    # and closes the connection. No authentication is attempted.
    class Scanner
      MITRE = ["T1046", "T1592.002"].freeze
      WEAK_KEX = %w[
        diffie-hellman-group1-sha1 diffie-hellman-group14-sha1
        diffie-hellman-group-exchange-sha1 gss-group1-sha1-
        gss-group14-sha1-
      ].freeze
      WEAK_CIPHERS = %w[
        3des-cbc arcfour arcfour128 arcfour256 blowfish-cbc cast128-cbc
        aes128-cbc aes192-cbc aes256-cbc rijndael-cbc@lysator.liu.se
      ].freeze
      WEAK_MACS = %w[
        hmac-md5 hmac-md5-96 hmac-md5-etm@openssh.com
        hmac-sha1 hmac-sha1-96 hmac-sha1-etm@openssh.com
        hmac-sha1-96-etm@openssh.com umac-64@openssh.com
      ].freeze
      WEAK_HOST_KEYS = %w[ssh-dss ssh-rsa].freeze

      def initialize(target, port: nil, timeout: 5)
        @raw = target.to_s.strip
        @host = Vexora::HTTP.host(@raw)
        @port = port || 22
        @timeout = timeout.to_f
      end

      def scan
        socket = Socket.tcp(@host, @port, connect_timeout: @timeout)
        begin
          Timeout.timeout(@timeout) { handshake(socket) }
        ensure
          socket.close
        end
      rescue Timeout::Error
        { host: @host, port: @port, error: "SSH handshake timed out after #{@timeout}s" }
      rescue StandardError => e
        { host: @host, port: @port, error: "SSH connection failed: #{e.message}" }
      end

      private

      def handshake(socket)
        banner_line = socket.gets("\n", 512)
        return { host: @host, port: @port, error: "No SSH banner received from #{@host}:#{@port}" } unless banner_line

        banner = banner_line.strip
        unless banner.start_with?("SSH-")
          return { host: @host, port: @port, banner: banner,
                   error: "Target did not return an SSH banner" }
        end

        info = parse_banner(banner)
        kex = nil
        kex_error = nil

        if %w[2.0 1.99].include?(info[:protocol])
          socket.write("SSH-2.0-Vexora_#{Vexora::VERSION}\r\n")
          payload = read_packet(socket)
          if payload && payload.getbyte(0) == 20
            kex = parse_kexinit(payload)
          else
            kex_error = "SSH server did not send a KEXINIT packet"
          end
        end

        build_result(info, kex, kex_error)
      end

      def parse_banner(banner)
        match = banner.match(/\ASSH-([0-9.]+)-(.+)\z/)
        if match
          { banner: banner, protocol: match[1], software: match[2] }
        else
          parts = banner.split("-", 3)
          { banner: banner, protocol: parts[1], software: parts[2].to_s }
        end
      end

      def read_packet(socket)
        header = read_exact(socket, 4)
        return nil unless header

        packet_length = header.unpack1("N")
        raise Vexora::Error, "Invalid SSH packet length" if packet_length < 5 || packet_length > 35_000

        body = read_exact(socket, packet_length)
        return nil unless body

        padding_length = body.getbyte(0)
        payload_length = packet_length - padding_length - 1
        return nil if payload_length <= 0

        body[1, payload_length]
      end

      def read_exact(socket, length)
        buffer = +""
        while buffer.bytesize < length
          chunk = socket.read(length - buffer.bytesize)
          return nil if chunk.nil? || chunk.empty?

          buffer << chunk
        end
        buffer
      end

      def parse_kexinit(payload)
        return nil unless payload.getbyte(0) == 20
        return nil if payload.bytesize < 17

        offset = 17
        names = []
        10.times do
          return nil if offset + 4 > payload.bytesize

          length = payload[offset, 4].unpack1("N")
          offset += 4
          return nil if offset + length > payload.bytesize

          value = payload[offset, length].to_s
          offset += length
          names << (value.empty? ? [] : value.split(","))
        end

        {
          kex_algorithms: names[0],
          host_key_algorithms: names[1],
          encryption_client_to_server: names[2],
          encryption_server_to_client: names[3],
          mac_client_to_server: names[4],
          mac_server_to_client: names[5],
          compression_client_to_server: names[6],
          compression_server_to_client: names[7]
        }
      end

      def build_result(info, kex, kex_error)
        findings = build_findings(info, kex)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        result = {
          host: @host,
          port: @port,
          banner: info[:banner],
          protocol: info[:protocol],
          software: info[:software],
          kex_algorithms: kex ? kex[:kex_algorithms] : [],
          host_key_algorithms: kex ? kex[:host_key_algorithms] : [],
          encryption_algorithms: kex ? (kex[:encryption_client_to_server] | kex[:encryption_server_to_client]) : [],
          mac_algorithms: kex ? (kex[:mac_client_to_server] | kex[:mac_server_to_client]) : [],
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
        result[:error] = kex_error if kex_error
        result
      end

      def build_findings(info, kex)
        findings = []

        if info[:protocol].to_s.start_with?("1.")
          findings << finding("ssh_protocol_v1", "high",
                              "SSH protocol #{info[:protocol]} is supported (legacy SSHv1 compatibility)")
        end

        if info[:software] && !info[:software].empty?
          findings << finding("ssh_banner_disclosed", "low",
                              "SSH banner discloses software: #{info[:software]}")
        end

        return findings unless kex

        weak_kex = kex[:kex_algorithms] & WEAK_KEX
        unless weak_kex.empty?
          findings << finding("weak_kex_algorithms", "medium",
                              "SSH server offers legacy key-exchange algorithms: #{weak_kex.join(', ')}",
                              algorithms: weak_kex)
        end

        ciphers = kex[:encryption_client_to_server] | kex[:encryption_server_to_client]
        weak_ciphers = ciphers & WEAK_CIPHERS
        unless weak_ciphers.empty?
          findings << finding("weak_cipher_algorithms", "medium",
                              "SSH server offers legacy ciphers: #{weak_ciphers.join(', ')}",
                              algorithms: weak_ciphers)
        end

        macs = kex[:mac_client_to_server] | kex[:mac_server_to_client]
        weak_macs = macs & WEAK_MACS
        unless weak_macs.empty?
          findings << finding("weak_mac_algorithms", "low",
                              "SSH server offers legacy MAC algorithms: #{weak_macs.join(', ')}",
                              algorithms: weak_macs)
        end

        weak_host_keys = kex[:host_key_algorithms] & WEAK_HOST_KEYS
        unless weak_host_keys.empty?
          severity = weak_host_keys.include?("ssh-dss") ? "medium" : "low"
          findings << finding("weak_host_key_algorithms", severity,
                              "SSH server offers legacy host-key algorithms: #{weak_host_keys.join(', ')}",
                              algorithms: weak_host_keys)
        end

        findings
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "ssh",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
