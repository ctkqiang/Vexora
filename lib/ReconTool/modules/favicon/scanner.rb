# frozen_string_literal: true

require "base64"
require "digest"

require "ReconTool/http"

module ReconTool
  module Favicon
    # Fetches the favicon and computes fingerprints. The mmh3 hash uses the
    # Shodan convention (MurmurHash3 x86 32-bit over the base64-encoded bytes,
    # wrapped at 76 characters) so the value can be pivoted on Shodan.
    class Scanner
      MITRE = ["T1596"].freeze
      WRAP = 76

      def initialize(url, http: ReconTool::HTTP, path: "/favicon.ico")
        @base = ReconTool::HTTP.normalize(url)
        @http = http
        @path = path
      end

      def scan
        target = ReconTool::HTTP.join(@base, @path)
        return { url: @base, error: "Invalid favicon path" } unless target

        response, = @http.fetch(target)
        return { url: @base, error: "No favicon found" } unless response && response.code.to_i == 200

        data = response.body.to_s
        {
          url: @base,
          favicon_url: target,
          bytes: data.bytesize,
          mmh3: shodan_hash(data),
          md5: Digest::MD5.hexdigest(data),
          sha256: Digest::SHA256.hexdigest(data),
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "Favicon fetch failed: #{e.message}" }
      end

      private

      def shodan_hash(data)
        murmur_hash32(encode(data))
      end

      def encode(data)
        "#{Base64.strict_encode64(data).scan(/.{1,#{WRAP}}/).join("\n")}\n"
      end

      # MurmurHash3 x86 32-bit, returning a signed integer.
      def murmur_hash32(string, seed = 0)
        data = string.b
        length = data.bytesize
        hash = seed
        const1 = 0xcc9e2d51
        const2 = 0x1b873593
        mask = 0xffffffff

        rounded = length & ~0x3
        index = 0
        while index < rounded
          block = data[index, 4].unpack1("V")
          block = (block * const1) & mask
          block = ((block << 15) | (block >> 17)) & mask
          block = (block * const2) & mask

          hash ^= block
          hash = ((hash << 13) | (hash >> 19)) & mask
          hash = (hash * 5 + 0xe6546b64) & mask
          index += 4
        end

        hash = mix_tail(data, rounded, length, hash, const1, const2, mask)
        hash ^= length
        hash ^= hash >> 16
        hash = (hash * 0x85ebca6b) & mask
        hash ^= hash >> 13
        hash = (hash * 0xc2b2ae35) & mask
        hash ^= hash >> 16

        hash >= 0x80000000 ? hash - 0x100000000 : hash
      end

      def mix_tail(data, rounded, length, hash, const1, const2, mask)
        block = 0
        tail = length & 0x3

        block ^= data.getbyte(rounded + 2) << 16 if tail == 3
        block ^= data.getbyte(rounded + 1) << 8 if tail >= 2
        return hash if tail.zero?

        block ^= data.getbyte(rounded)
        block = (block * const1) & mask
        block = ((block << 15) | (block >> 17)) & mask
        block = (block * const2) & mask
        hash ^ block
      end
    end
  end
end
