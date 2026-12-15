# frozen_string_literal: true

require "resolv"
require "socket"

require "Vexora/http"
require "Vexora/modules/mdns/packet"

module Vexora
  module Mdns
    # Sends unicast mDNS queries to a host on the local link, enumerates
    # advertised service types, and resolves service instances (SRV/TXT/A).
    class Scanner
      MITRE = %w[T1016 T1046].freeze
      SERVICE_ENUM = "_services._dns-sd._udp.local"
      MAX_SERVICE_TYPES = 12
      SENSITIVE_SERVICES = %w[
        _ssh._tcp _sftp-ssh._tcp _smb._tcp _afpovertcp._tcp _rdp._tcp
        _nfs._tcp _ftp._tcp _telnet._tcp _workstation._tcp
      ].freeze

      def initialize(target, port: 5353, timeout: 3)
        @target = target.to_s.strip
        @port = (port || 5353).to_i
        @timeout = timeout.to_f
      end

      def scan
        host = resolve_host(Vexora::HTTP.host(@target))
        return { target: @target, error: "Failed to resolve mDNS target #{@target}" } unless host

        socket = UDPSocket.new(host.include?(":") ? Socket::AF_INET6 : Socket::AF_INET)
        records = collect_records(socket, host)
        service_types = service_types_from(records)

        finalize({
                   target: @target,
                   host: host,
                   port: @port,
                   responded: !records.empty?,
                   service_types: service_types,
                   services: build_services(service_types, records),
                   records_seen: records.size,
                   findings: [],
                   summary: {},
                   mitre: Vexora::Mitre.techniques(MITRE)
                 })
      rescue StandardError => e
        { target: @target, error: "mDNS query failed: #{e.message}" }
      ensure
        socket&.close
      end

      private

      def resolve_host(host)
        return host if host.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z/) || host.include?(":")

        Resolv.getaddress(host)
      rescue StandardError
        host.empty? ? nil : host
      end

      def collect_records(socket, host)
        send_query(socket, host, SERVICE_ENUM)
        records = decode_packets(collect_packets(socket, @timeout))

        types = service_types_from(records)
        unless types.empty?
          types.each { |type| send_query(socket, host, type) }
          records += decode_packets(collect_packets(socket, @timeout))
        end

        records
      end

      def send_query(socket, host, name)
        packet = Packet.encode_query(name, "PTR")
        socket.send(packet, 0, host, @port)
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

      def decode_packets(packets)
        packets.flat_map { |data| Packet.decode(data)[:records] }
               .reject { |record| record[:data].nil? }
      end

      def service_types_from(records)
        types = records.each_with_object([]) do |record, list|
          next unless record[:type] == "PTR"

          if record[:name] == SERVICE_ENUM
            list << Packet.normalize(record[:data])
          elsif record[:name].start_with?("_") && record[:name].match?(/\._(?:tcp|udp)\.local\z/)
            list << record[:name]
          end
        end
        types.map { |type| Packet.normalize(type) }.uniq.first(MAX_SERVICE_TYPES)
      end

      def build_services(service_types, records)
        instances = records.each_with_object([]) do |record, list|
          next unless record[:type] == "PTR" && record[:name] != SERVICE_ENUM
          next unless service_types.include?(record[:name])

          instance = Packet.normalize(record[:data])
          list << { type: record[:name], instance: instance }
        end.uniq

        instances.map do |instance|
          describe_service(instance[:type], instance[:instance], records)
        end
      end

      def describe_service(type, instance, records)
        srv = records.find { |record| record[:type] == "SRV" && record[:name] == instance }
        txt = records.find { |record| record[:type] == "TXT" && record[:name] == instance }
        host = srv && srv[:data] && srv[:data][:target]
        port = srv && srv[:data] && srv[:data][:port]
        address_records = records.select do |record|
          host && %w[A AAAA].include?(record[:type]) && record[:name] == host
        end
        addresses = address_records.map { |record| record[:data] }.uniq

        {
          type: type,
          instance: instance,
          host: host,
          port: port,
          addresses: addresses,
          txt: txt_hash(txt ? txt[:data] : [])
        }
      end

      def txt_hash(strings)
        Array(strings).each_with_object({}) do |entry, hash|
          next if entry.to_s.empty?

          key, value = entry.split("=", 2)
          hash[key] = value.to_s
        end
      end

      def findings_for(services)
        services.each_with_object([]) do |service, findings|
          base_type = service[:type].sub(/\.local\z/, "")
          next unless SENSITIVE_SERVICES.include?(base_type)

          findings << {
            type: "mdns_sensitive_service",
            category: "mdns",
            severity: "low",
            service: service[:type],
            instance: service[:instance],
            host: service[:host],
            port: service[:port],
            description: "mDNS advertises #{base_type} service '#{service[:instance]}'" \
                         "#{service[:host] ? " on #{service[:host]}:#{service[:port]}" : ""}"
          }.merge(mitre: Vexora::Mitre.techniques(MITRE))
        end
      end

      def finalize(result)
        findings = findings_for(result[:services])
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        result.merge(
          findings: findings,
          service_count: result[:services].size,
          summary: {
            service_types: result[:service_types].size,
            services: result[:services].size,
            total: findings.size,
            by_severity: by_severity
          }
        )
      end
    end
  end
end
