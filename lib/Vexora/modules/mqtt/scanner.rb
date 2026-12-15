# frozen_string_literal: true

require "openssl"
require "securerandom"
require "socket"
require "timeout"

require "Vexora/http"

module Vexora
  module Mqtt
    # Opens an MQTT 3.1.1 connection with no credentials and inspects the
    # CONNACK return code. No PUBLISH or SUBSCRIBE packets are sent.
    class Scanner
      MITRE = ["T1046", "T1592.002"].freeze
      RETURN_CODES = {
        0 => "Connection Accepted",
        1 => "Unacceptable Protocol Version",
        2 => "Identifier Rejected",
        3 => "Server Unavailable",
        4 => "Bad Username or Password",
        5 => "Not Authorized"
      }.freeze

      def initialize(target, port: 1883, timeout: 5, tls: false)
        @raw = target.to_s.strip
        @host = Vexora::HTTP.host(@raw)
        @port = (port || 1883).to_i
        @timeout = timeout.to_f
        @tls = tls
      end

      def scan
        socket = connect
        return error_result("MQTT connection failed for #{@host}:#{@port}") unless socket

        begin
          Timeout.timeout(@timeout) do
            socket.write(connect_packet)
            response = read_packet(socket)
            return error_result("No MQTT CONNACK received") unless response

            parse_connack(response)
          end
        ensure
          begin
            socket.close
          rescue StandardError
            nil
          end
        end
      rescue Timeout::Error
        error_result("MQTT probe timed out after #{@timeout}s")
      rescue StandardError => e
        error_result("MQTT probe failed: #{e.message}")
      end

      private

      def connect
        tcp = Socket.tcp(@host, @port, connect_timeout: @timeout)
        return tcp unless @tls

        context = OpenSSL::SSL::SSLContext.new
        context.verify_mode = OpenSSL::SSL::VERIFY_NONE
        ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
        ssl.hostname = @host if ssl.respond_to?(:hostname=)
        ssl.sync_close = true
        ssl.connect
        ssl
      rescue StandardError
        begin
          tcp&.close
        rescue StandardError
          nil
        end
        nil
      end

      def connect_packet
        client_id = "vexora-#{SecureRandom.hex(4)}"
        body = "\x00\x04MQTT".b + "\x04".b + "\x02".b + [60].pack("n") +
               [client_id.bytesize].pack("n") + client_id.b
        "\x10".b + encode_remaining_length(body.bytesize) + body
      end

      def encode_remaining_length(length)
        bytes = []
        loop do
          digit = length % 128
          length /= 128
          digit |= 0x80 if length.positive?
          bytes << digit
          break if length.zero?
        end
        bytes.pack("C*")
      end

      def read_packet(socket)
        first = socket.read(1)
        return nil if first.nil? || first.empty?

        remaining = 0
        multiplier = 1
        loop do
          byte = socket.read(1)
          return nil if byte.nil? || byte.empty?

          value = byte.getbyte(0)
          remaining += (value & 0x7f) * multiplier
          break if (value & 0x80).zero?

          multiplier *= 128
          return nil if multiplier > 128 * 128 * 128
        end

        body = remaining.positive? ? socket.read(remaining).to_s.b : "".b
        { header: first.getbyte(0), body: body }
      end

      def parse_connack(response)
        unless response[:header] == 0x20
          return error_result("Unexpected MQTT response header 0x#{format("%02x", response[:header])}")
        end

        body = response[:body].to_s
        return error_result("Malformed MQTT CONNACK") if body.bytesize < 2

        return_code = body.getbyte(1)
        accepted = return_code.zero?
        findings = accepted ? [anonymous_finding] : []
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          target: @raw,
          host: @host,
          port: @port,
          tls: @tls,
          accepted: accepted,
          return_code: return_code,
          return_message: RETURN_CODES[return_code] || "Unknown return code",
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def anonymous_finding
        {
          type: "mqtt_anonymous_access",
          category: "mqtt",
          severity: "high",
          description: "MQTT broker accepted an anonymous CONNECT without credentials",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def error_result(message)
        { target: @raw, host: @host, port: @port, tls: @tls, error: message }
      end
    end
  end
end
