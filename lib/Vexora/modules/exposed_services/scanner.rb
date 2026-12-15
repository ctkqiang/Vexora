# frozen_string_literal: true

require "json"
require "socket"

require "Vexora/http"

module Vexora
  module ExposedServices
    # Probes a curated set of common admin/database/cache/web service ports.
    # Only non-destructive, read-only checks are used: HTTP GET, banner reads,
    # Redis PING and Memcached version. No brute force or write commands.
    class Scanner
      MITRE = ["T1046"].freeze
      CONCURRENCY = 8

      DEFAULT_SERVICES = {
        21 => { service: "ftp", protocol: :banner },
        22 => { service: "ssh", protocol: :banner },
        25 => { service: "smtp", protocol: :banner },
        80 => { service: "http", protocol: :http, scheme: "http" },
        443 => { service: "https", protocol: :http, scheme: "https" },
        3000 => { service: "http", protocol: :http, scheme: "http" },
        3306 => { service: "mysql", protocol: :tcp },
        3389 => { service: "rdp", protocol: :tcp },
        5432 => { service: "postgresql", protocol: :tcp },
        5601 => { service: "http", protocol: :http, scheme: "http" },
        5672 => { service: "amqp", protocol: :tcp },
        5900 => { service: "vnc", protocol: :banner },
        6379 => { service: "redis", protocol: :redis },
        8080 => { service: "http", protocol: :http, scheme: "http" },
        8443 => { service: "https", protocol: :http, scheme: "https" },
        8888 => { service: "http", protocol: :http, scheme: "http" },
        9000 => { service: "http", protocol: :http, scheme: "http" },
        9090 => { service: "http", protocol: :http, scheme: "http" },
        9200 => { service: "http", protocol: :http, scheme: "http" },
        9300 => { service: "elasticsearch_transport", protocol: :tcp },
        11_211 => { service: "memcached", protocol: :memcached },
        15_672 => { service: "http", protocol: :http, scheme: "http" },
        2375 => { service: "docker", protocol: :http, scheme: "http", path: "/version" },
        2376 => { service: "docker", protocol: :http, scheme: "https", path: "/version" },
        27_017 => { service: "mongodb", protocol: :tcp }
      }.freeze

      FINGERPRINTS = [
        { name: "Grafana", pattern: /grafana/i },
        { name: "QuestDB", pattern: /questdb/i },
        { name: "Kibana", pattern: /kibana/i },
        { name: "Prometheus", pattern: /prometheus/i },
        { name: "Portainer", pattern: /portainer/i },
        { name: "MinIO", pattern: /minio/i },
        { name: "Jenkins", pattern: /jenkins/i },
        { name: "Kubernetes Dashboard", pattern: /kubernetes[ -]dashboard/i },
        { name: "Swagger UI", pattern: /swagger[ -]ui/i },
        { name: "RabbitMQ Management", pattern: /rabbitmq management/i },
        { name: "Spring Boot", pattern: /whitelabel error page/i }
      ].freeze

      DATABASE_SERVICE = /\A(?:redis|memcached|mysql|postgresql|mongodb|amqp|elasticsearch_transport)\z/i.freeze
      TITLE = %r{<title[^>]*>(.*?)</title>}mi.freeze

      def initialize(target, ports: nil, timeout: 2, http: Vexora::HTTP, services: DEFAULT_SERVICES)
        @target = target.to_s.strip
        @host = Vexora::HTTP.host(@target)
        @ports = normalize_ports(ports)
        @timeout = timeout.to_f
        @http = http
        @services = services
      end

      def scan
        results = []
        @ports.each_slice(CONCURRENCY) do |batch|
          threads = batch.map { |port| Thread.new { [port, probe_port(port)] } }
          threads.each do |thread|
            port, service = thread.value
            results << [port, service] if service
          end
        end

        services = results.sort_by { |entry| entry[0] }.map { |entry| entry[1] }
        findings = build_findings(services)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          target: @target,
          host: @host,
          ports_scanned: @ports.size,
          open_port_count: services.size,
          services: services,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { target: @target, host: @host, error: "Exposed services probe failed: #{e.message}" }
      end

      private

      def normalize_ports(ports)
        list = if ports.nil?
                 DEFAULT_SERVICES.keys
               elsif ports.is_a?(String)
                 ports.split(",").map(&:strip).reject(&:empty?).map(&:to_i)
               else
                 Array(ports).map(&:to_i)
               end
        list.select { |port| port.between?(1, 65_535) }.uniq.sort
      end

      def probe_port(port)
        info = @services[port] || { service: "http", protocol: :http, scheme: "http" }
        case info[:protocol]
        when :http, :https
          socket = connect(port)
          return nil unless socket

          socket.close
          http_probe(port, info)
        when :banner
          banner_probe(port, info)
        when :redis
          redis_probe(port, info)
        when :memcached
          memcached_probe(port, info)
        else
          socket = connect(port)
          return nil unless socket

          socket.close
          { port: port, open: true, protocol: "tcp", service: info[:service], kind: :plain, unauth: false }
        end
      rescue StandardError
        nil
      end

      def connect(port)
        Socket.tcp(@host, port, connect_timeout: @timeout)
      rescue StandardError
        nil
      end

      def http_probe(port, info)
        scheme = info[:scheme] || "http"
        path = info[:path] || "/"
        url = "#{scheme}://#{@host}:#{port}#{path}"
        response = @http.request(url, open_timeout: @timeout, read_timeout: @timeout)
        entry = {
          port: port, open: true, protocol: scheme, service: info[:service], kind: :plain,
          unauth: false, http_status: nil, title: nil, server: nil
        }
        return entry unless response

        body = response.body.to_s.dup.force_encoding("UTF-8")
        headers = response.each_header.to_h
        title = extract_title(body)
        server = headers["server"]
        entry[:http_status] = response.code.to_i
        entry[:title] = title
        entry[:server] = server

        special = special_service(port, info, response, body)
        return entry.merge(special) if special

        haystack = [title, server, body[0, 4000]].compact.join(" ")
        fingerprint = FINGERPRINTS.find { |candidate| haystack.match?(candidate[:pattern]) }
        if fingerprint
          entry[:service] = fingerprint[:name]
          entry[:kind] = :admin
        elsif entry[:service].to_s.empty?
          entry[:service] = scheme
        end
        entry
      end

      def special_service(_port, info, response, body)
        if info[:path] == "/version" && response.code.to_i == 200
          parsed = parse_json(body)
          if parsed.is_a?(Hash) && (parsed["ApiVersion"] || parsed["Version"])
            return { service: "Docker API", kind: :high, unauth: true }
          end
        end

        if response.code.to_i == 200
          parsed = parse_json(body)
          if parsed.is_a?(Hash) && (parsed["cluster_name"] || parsed["tagline"].to_s.match?(/You Know, for Search/i) ||
                                    (parsed["version"].is_a?(Hash) && parsed["version"]["number"]))
            return { service: "Elasticsearch", kind: :high, unauth: true }
          end
        end
        nil
      end

      def extract_title(body)
        match = body.match(TITLE)
        return nil unless match

        match[1].to_s.gsub(/<[^>]+>/, " ").gsub(/\s+/, " ").strip[0, 120]
      end

      def banner_probe(port, info)
        socket = connect(port)
        return nil unless socket

        banner = read_from(socket)
        socket.close
        { port: port, open: true, protocol: "tcp", service: info[:service], kind: :plain,
          unauth: false, banner: banner }
      rescue StandardError
        nil
      end

      def redis_probe(port, _info)
        socket = connect(port)
        return nil unless socket

        socket.write("PING\r\n")
        line = read_line(socket).to_s
        socket.close
        entry = { port: port, open: true, protocol: "tcp", service: "Redis", kind: :plain,
                  unauth: false, banner: line[0, 200] }
        if line.include?("+PONG")
          entry[:unauth] = true
        elsif line.include?("-NOAUTH") || line.include?("-ERR")
          entry[:auth_required] = line.include?("-NOAUTH")
        end
        entry
      rescue StandardError
        nil
      end

      def memcached_probe(port, _info)
        socket = connect(port)
        return nil unless socket

        socket.write("version\r\n")
        line = read_line(socket).to_s
        socket.close
        {
          port: port, open: true, protocol: "tcp", service: "Memcached", kind: :plain,
          unauth: line.start_with?("VERSION"), banner: line[0, 200]
        }
      rescue StandardError
        nil
      end

      def read_from(socket)
        ready = IO.select([socket], nil, nil, [@timeout, 1.0].min)
        return "" unless ready

        socket.readpartial(256).to_s.encode("UTF-8", invalid: :replace, undef: :replace).strip
      rescue StandardError
        ""
      end

      def read_line(socket)
        read_from(socket).lines.first.to_s.strip
      end

      def parse_json(body)
        return nil if body.strip.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def build_findings(services)
        services.map do |entry|
          port = entry[:port]
          service = entry[:service].to_s
          label = service.empty? ? "service" : service
          extra = { port: port, service: service, protocol: entry[:protocol] }
          extra[:title] = entry[:title] if entry[:title]
          extra[:banner] = entry[:banner] if entry[:banner] && !entry[:banner].empty?

          if entry[:unauth]
            type = case service
                   when /\ARedis\z/i then "redis_unauthenticated"
                   when /\AMemcached\z/i then "memcached_unauthenticated"
                   when /\AElasticsearch\z/i then "elasticsearch_exposed"
                   when /\ADocker API\z/i then "docker_api_unauthenticated"
                   else "service_unauthenticated"
                   end
            finding(type, "high", "#{label} on port #{port} answers without authentication", extra)
          elsif entry[:kind] == :admin
            finding("admin_service_exposed", "medium",
                    "#{label} admin interface exposed on port #{port}", extra)
          elsif service.match?(DATABASE_SERVICE)
            finding("database_service_exposed", "medium",
                    "#{label} service port #{port} is exposed", extra)
          else
            finding("service_port_open", "low", "Open port #{port} (#{label})", extra)
          end
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "exposed_services",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end
    end
  end
end
