# frozen_string_literal: true

require "ipaddr"
require "socket"

module Vexora
  # Minimal DNS message encoder/decoder for the record types Ruby's Resolv does
  # not model (DS, DNSKEY, RRSIG, AXFR). Used by the `dnssec` and `zone_transfer`
  # modules.
  module DnsQuery
    TYPES = {
      a: 1, ns: 2, cname: 5, soa: 6, ptr: 12, mx: 15, txt: 16,
      aaaa: 28, srv: 33, ds: 43, rrsig: 46, dnskey: 48, axfr: 252
    }.freeze

    TYPE_NAMES = TYPES.invert.freeze

    RCODES = {
      0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN",
      4 => "NOTIMP", 5 => "REFUSED"
    }.freeze

    class Error < StandardError; end

    module_function

    def encode_name(name)
      labels = name.to_s.sub(/\.\z/, "").split(".")
      "#{labels.map { |label| [label.bytesize].pack("C") + label }.join}\x00"
    end

    def encode_query(name, type, id: 0x1d2b)
      type_value = TYPES.fetch(type.to_s.downcase.to_sym)
      header = [id, 0x0100, 1, 0, 0, 0].pack("n6")

      header + encode_name(name) + [type_value, 1].pack("n2")
    end

    def decode_message(data)
      id, flags, qdcount, ancount, nscount, arcount = data.unpack("n6")
      offset = 12
      qdcount.times { offset = skip_question(data, offset) }

      answers = []
      (ancount + nscount + arcount).times do
        record, offset = decode_record(data, offset)
        answers << record if record
      end

      {
        id: id,
        rcode: flags & 0x0f,
        truncated: (flags & 0x0200) != 0,
        answers: answers
      }
    end

    def query(name, type, server: nil, timeout: 5, tcp: false)
      message = encode_query(name, type)
      response = tcp ? exchange_tcp(message, server, timeout) : exchange_udp(message, server, timeout)
      decoded = decode_message(response)

      if decoded[:truncated] && !tcp
        response = exchange_tcp(message, server, timeout)
        decoded = decode_message(response)
      end

      decoded
    end

    # AXFR over TCP. Returns the decoded answers collected until the closing
    # SOA (or the server closes the connection).
    def axfr(domain, server:, timeout: 10)
      message = encode_query(domain, :axfr, id: 0x2c4d)
      socket = open_tcp(server, timeout)

      begin
        socket.write([message.bytesize].pack("n") + message)
        records = []
        soa_seen = 0

        while soa_seen < 2
          header = socket.read(2)
          break unless header && header.bytesize == 2

          length = header.unpack1("n")
          body = socket.read(length)
          break unless body && body.bytesize == length

          decoded = decode_message(body)
          raise Error, RCODES.fetch(decoded[:rcode], "RCODE #{decoded[:rcode]}") unless decoded[:rcode].zero?

          decoded[:answers].each do |record|
            soa_seen += 1 if record[:type] == "SOA"
            records << record
          end
        end

        records
      ensure
        socket.close
      end
    end

    # --- message helpers ---------------------------------------------------

    def skip_question(data, offset)
      _name, offset = decode_name(data, offset)
      offset + 4
    end

    def decode_name(data, offset, depth = 0)
      labels = []
      loop do
        raise Error, "DNS name pointer loop" if depth > 20

        length = data.getbyte(offset)
        break if length.nil? || length.zero?

        if (length & 0xc0) == 0xc0
          pointer = ((length & 0x3f) << 8) | data.getbyte(offset + 1)
          suffix, = decode_name(data, pointer, depth + 1)
          labels << suffix unless suffix.empty?
          return [labels.join("."), offset + 2]
        end

        labels << data[offset + 1, length]
        offset += length + 1
      end

      [labels.join("."), offset + 1]
    end

    def decode_record(data, offset)
      name, offset = decode_name(data, offset)
      type_value, _klass, ttl, rdlength = data[offset, 10].unpack("n2Nn")
      offset += 10
      rdata = data[offset, rdlength]
      offset += rdlength

      {
        name: name,
        type: TYPE_NAMES.fetch(type_value, "TYPE#{type_value}"),
        ttl: ttl,
        data: decode_rdata(data, offset - rdlength, rdlength, type_value, rdata)
      }
    rescue StandardError
      [nil, data.bytesize]
    end

    def decode_rdata(message, offset, _length, type_value, rdata)
      case TYPE_NAMES[type_value]
      when "A" then rdata.unpack("C4").join(".")
      when "AAAA" then IPAddr.new(rdata.unpack1("H32")).to_s
      when "CNAME", "NS", "PTR" then decode_name(message, offset).first
      when "MX" then decode_name(message, offset + 2).first
      when "TXT" then rdata[1..].to_s
      when "DS" then rdata.unpack("n2H*").join(" ")
      when "DNSKEY" then rdata.unpack("n2H*").join(" ")
      else rdata.unpack1("H*").to_s
      end
    rescue StandardError
      rdata.unpack1("H*").to_s
    end

    # --- transport ---------------------------------------------------------

    def exchange_udp(message, server, timeout)
      server ||= resolv_server
      socket = UDPSocket.new
      socket.connect(server, 53)
      socket.send(message, 0)

      ready = IO.select([socket], nil, nil, timeout)
      raise Error, "DNS query timed out" unless ready

      socket.recv(65_535)
    ensure
      socket&.close
    end

    def exchange_tcp(message, server, timeout)
      socket = open_tcp(server, timeout)

      begin
        socket.write([message.bytesize].pack("n") + message)
        header = socket.read(2)
        raise Error, "DNS TCP read failed" unless header && header.bytesize == 2

        socket.read(header.unpack1("n"))
      ensure
        socket.close
      end
    end

    def open_tcp(server, timeout)
      server ||= resolv_server
      socket = Socket.tcp(server, 53, connect_timeout: timeout)
      socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVTIMEO, [timeout, 0].pack("l_2"))
      socket
    end

    def resolv_server
      require "resolv"
      Resolv::DNS::Config.default_config_hash[:nameserver]&.first || "8.8.8.8"
    rescue StandardError
      "8.8.8.8"
    end
  end
end
