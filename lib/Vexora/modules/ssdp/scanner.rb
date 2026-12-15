# frozen_string_literal: true

require "resolv"
require "socket"

require "Vexora/http"
require "Vexora/version"

module Vexora
  module Ssdp
    # Sends a unicast SSDP M-SEARCH to a host on the local link, collects
    # responses, and optionally fetches each device description XML.
    class Scanner
      MITRE = ["T1046"].freeze
      GATEWAY_PATTERN = /InternetGatewayDevice|WANIPConnection|WANPPPConnection/i.freeze
      DESCRIPTION_TAGS = {
        "deviceType" => :device_type,
        "friendlyName" => :friendly_name,
        "manufacturer" => :manufacturer,
        "modelName" => :model_name,
        "modelNumber" => :model_number,
        "firmwareVersion" => :firmware_version,
        "serialNumber" => :serial_number,
        "UDN" => :udn
      }.freeze

      def initialize(target, port: 1900, timeout: 3, http: Vexora::HTTP)
        @target = target.to_s.strip
        @port = (port || 1900).to_i
        @timeout = timeout.to_f
        @http = http
      end

      def scan
        host = resolve_host(Vexora::HTTP.host(@target))
        return { target: @target, error: "Failed to resolve SSDP target #{@target}" } unless host

        responses = discover(host)
        devices = responses.map { |response| build_device(response) }
        findings = build_findings(devices)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          target: @target,
          host: host,
          port: @port,
          responded: !responses.empty?,
          device_count: devices.size,
          devices: devices,
          findings: findings,
          summary: { devices: devices.size, total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { target: @target, error: "SSDP discovery failed: #{e.message}" }
      end

      private

      def resolve_host(host)
        return host if host.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z/) || host.include?(":")

        Resolv.getaddress(host)
      rescue StandardError
        host.empty? ? nil : host
      end

      def discover(host)
        socket = UDPSocket.new(host.include?(":") ? Socket::AF_INET6 : Socket::AF_INET)
        socket.send(msearch, 0, host, @port)
        packets = collect_packets(socket, @timeout)
        packets.map { |packet| parse_response(packet) }.compact
               .uniq { |response| response[:usn] || [response[:st], response[:location]] }
      ensure
        socket&.close
      end

      def msearch
        [
          "M-SEARCH * HTTP/1.1",
          "HOST: 239.255.255.250:1900",
          'MAN: "ssdp:discover"',
          "MX: 2",
          "ST: ssdp:all",
          "USER-AGENT: Vexora/#{Vexora::VERSION}",
          "",
          ""
        ].join("\r\n")
      end

      def collect_packets(socket, timeout)
        deadline = Time.now + timeout
        packets = []
        loop do
          remaining = deadline - Time.now
          break if remaining <= 0

          ready = IO.select([socket], nil, nil, remaining)
          break unless ready

          data, = socket.recvfrom(65_535)
          packets << data
        end
        packets
      rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH, IOError
        packets
      end

      def parse_response(data)
        lines = data.to_s.force_encoding("UTF-8").scrub.split(/\r?\n/)
        return nil unless lines.first.to_s.match?(%r{\AHTTP/1\.[01]\s+200}i)

        headers = {}
        lines.drop(1).each do |line|
          name, value = line.split(":", 2)
          next unless value

          headers[name.strip.downcase] = value.strip
        end

        {
          location: headers["location"],
          server: headers["server"],
          st: headers["st"],
          usn: headers["usn"],
          cache_control: headers["cache-control"],
          date: headers["date"]
        }
      end

      def build_device(response)
        xml = fetch_description(response[:location])
        {
          st: response[:st],
          usn: response[:usn],
          location: response[:location],
          server: response[:server],
          description: xml ? parse_description(xml) : nil
        }
      end

      def fetch_description(location)
        return nil unless location.to_s.match?(%r{\Ahttps?://}i)

        @http.fetch_text(location)
      rescue StandardError
        nil
      end

      def parse_description(xml)
        text = xml.to_s
        DESCRIPTION_TAGS.each_with_object({}) do |(tag, key), description|
          match = text.match(%r{<#{tag}[^>]*>(.*?)</#{tag}>}mi)
          next unless match

          description[key] = unescape(match[1].to_s.strip)
        end
      end

      def unescape(value)
        value.gsub("&lt;", "<").gsub("&gt;", ">").gsub("&quot;", '"')
             .gsub("&apos;", "'").gsub("&amp;", "&")
      end

      def build_findings(devices)
        devices.each_with_object([]) do |device, findings|
          description = device[:description] || {}
          label = description[:friendly_name] || device[:st] || device[:location] || "UPnP device"
          gateway = [device[:st], description[:device_type]].compact.any? { |value| value.match?(GATEWAY_PATTERN) }

          findings << if gateway
                        finding(
                          "upnp_internet_gateway", "medium",
                          "UPnP Internet Gateway Device exposed: #{label}",
                          device: label, location: device[:location], usn: device[:usn]
                        )
                      else
                        finding(
                          "upnp_device_exposed", "low",
                          "UPnP device exposed: #{label}",
                          device: label, location: device[:location], usn: device[:usn]
                        )
                      end
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "ssdp",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
