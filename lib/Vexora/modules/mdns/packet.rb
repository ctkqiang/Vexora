# frozen_string_literal: true

require "ipaddr"

module Vexora
  module Mdns
    # Minimal DNS wire-format codec for mDNS/DNS-SD queries and responses.
    module Packet
      TYPES = {
        "A" => 1,
        "PTR" => 12,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "NSEC" => 47,
        "ANY" => 255
      }.freeze
      TYPE_NAMES = TYPES.invert.freeze

      module_function

      def normalize(name)
        name.to_s.sub(/\.\z/, "").downcase
      end

      def encode_name(name)
        labels = name.to_s.sub(/\.\z/, "").split(".")
        labels.map { |label| [label.bytesize].pack("C") + label.b }.join.b + "\0".b
      end

      # Builds a standard query. The QU bit (0x8000) asks mDNS responders to
      # send a unicast reply to the source socket.
      def encode_query(name, type = "PTR", id: 0)
        header = [id & 0xffff, 0x0000, 1, 0, 0, 0].pack("n6")
        qtype = TYPES.fetch(type.to_s.upcase)
        header + encode_name(name) + [qtype, 0x8001].pack("n2")
      end

      def decode(data)
        result = { questions: [], records: [] }
        return result if data.nil? || data.bytesize < 12

        _id, _flags, qdcount, ancount, nscount, arcount = data.unpack("n6")
        offset = 12

        qdcount.times do
          name, offset = decode_name(data, offset)
          break if offset + 4 > data.bytesize

          qtype, _qclass = data[offset, 4].unpack("n2")
          offset += 4
          result[:questions] << { name: normalize(name), type: TYPE_NAMES[qtype] || qtype.to_s }
        end

        if result[:questions].size == qdcount
          (ancount + nscount + arcount).times do
            record, offset = decode_record(data, offset)
            break unless record

            result[:records] << record
          end
        end

        result
      rescue StandardError
        result
      end

      def decode_name(data, offset, depth = 0)
        raise ArgumentError, "DNS name pointer loop" if depth > 20

        labels = []
        loop do
          length = data.getbyte(offset)
          raise ArgumentError, "Truncated DNS name" if length.nil?

          if length.zero?
            return [labels.join("."), offset + 1]
          elsif (length & 0xc0) == 0xc0
            pointer_byte = data.getbyte(offset + 1)
            raise ArgumentError, "Truncated DNS pointer" if pointer_byte.nil?

            pointer = ((length & 0x3f) << 8) | pointer_byte
            suffix, = decode_name(data, pointer, depth + 1)
            labels << suffix unless suffix.empty?
            return [labels.join("."), offset + 2]
          end

          raise ArgumentError, "Invalid DNS label length" if length > 63 || offset + 1 + length > data.bytesize

          labels << data[offset + 1, length].to_s.force_encoding("UTF-8").scrub
          offset += length + 1
        end
      end

      def decode_record(data, offset)
        name, offset = decode_name(data, offset)
        return [nil, offset] if offset + 10 > data.bytesize

        type_value, _klass, ttl, rdlength = data[offset, 10].unpack("n2Nn")
        rdata_offset = offset + 10
        return [nil, data.bytesize] if rdata_offset + rdlength > data.bytesize

        rdata = data[rdata_offset, rdlength]
        record = {
          name: normalize(name),
          type: TYPE_NAMES[type_value] || "TYPE#{type_value}",
          ttl: ttl,
          data: decode_rdata(type_value, data, rdata_offset, rdata)
        }
        [record, rdata_offset + rdlength]
      end

      def decode_rdata(type_value, data, offset, rdata)
        case type_value
        when 1
          rdata.bytesize == 4 ? rdata.unpack("C4").join(".") : nil
        when 28
          rdata.bytesize == 16 ? IPAddr.new_ntoh(rdata).to_s : nil
        when 2, 5, 12
          decode_name(data, offset).first
        when 33
          return nil if rdata.bytesize < 7

          _priority, weight, port = rdata[0, 6].unpack("n3")
          target, = decode_name(data, offset + 6)
          { priority: _priority, weight: weight, port: port, target: normalize(target) }
        when 16
          decode_txt(rdata)
        end
      end

      def decode_txt(rdata)
        strings = []
        position = 0
        while position < rdata.bytesize
          length = rdata.getbyte(position)
          break if length.nil? || position + 1 + length > rdata.bytesize

          strings << rdata[position + 1, length].to_s.force_encoding("UTF-8").scrub
          position += 1 + length
        end
        strings
      end
    end
  end
end
