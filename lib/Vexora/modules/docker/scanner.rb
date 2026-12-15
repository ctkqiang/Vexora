# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Docker
    # Checks whether a Docker Engine API endpoint answers without
    # authentication and summarises its containers, images and volumes.
    class Scanner
      MITRE = ["T1046", "T1592.002"].freeze
      MAX_ITEMS = 100

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @raw = url.to_s.strip
        @base = Vexora::HTTP.normalize(@raw)
        @http = http
        @timeout = timeout.to_i
      end

      def scan
        version_response = get("/version")
        return base_result.merge(error: "Failed to reach target") unless version_response

        status = version_response.code.to_i
        version = parse_json(version_response.body)

        if [401, 403].include?(status)
          return base_result.merge(docker: true, authentication_required: true, status_code: status)
        end

        unless status == 200 && version.is_a?(Hash) && (version["ApiVersion"] || version["Version"])
          return base_result.merge(docker: false, authentication_required: false, status_code: status)
        end

        info = as_hash(parse_json_from(get("/info")))
        containers = as_array(parse_json_from(get("/containers/json?all=1")))
        images = as_array(parse_json_from(get("/images/json")))
        networks = as_array(parse_json_from(get("/networks")))
        volumes = as_array(volume_list(parse_json_from(get("/volumes"))))

        findings = [
          finding("docker_api_unauthenticated", "high",
                  "Docker Engine API answers without authentication (version #{version["Version"]})")
        ]

        {
          url: @raw,
          docker: true,
          authentication_required: false,
          status_code: status,
          version: version_summary(version),
          info: info_summary(info),
          containers: containers.first(MAX_ITEMS).map { |container| container_entry(container) },
          container_count: containers.size,
          image_count: images.size,
          volume_count: volumes.size,
          network_count: networks.size,
          findings: findings,
          summary: { total: findings.size,
                     by_severity: findings.each_with_object(Hash.new(0)) do |finding, acc|
                       acc[finding[:severity]] += 1
                     end },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        base_result.merge(error: "Docker API probe failed: #{e.message}")
      end

      private

      def get(path)
        url = Vexora::HTTP.join(@base, path)
        return nil unless url

        @http.request(url, open_timeout: @timeout, read_timeout: @timeout)
      end

      def parse_json_from(response)
        return nil unless response && response.code.to_i == 200

        parse_json(response.body)
      end

      def parse_json(body)
        return nil if body.to_s.empty?

        JSON.parse(body.to_s)
      rescue JSON::ParserError
        nil
      end

      def as_hash(value)
        value.is_a?(Hash) ? value : {}
      end

      def as_array(value)
        value.is_a?(Array) ? value : []
      end

      def volume_list(value)
        return value if value.is_a?(Array)
        return value["Volumes"] if value.is_a?(Hash) && value["Volumes"].is_a?(Array)

        []
      end

      def version_summary(version)
        {
          version: version["Version"],
          api_version: version["ApiVersion"],
          os: version["Os"],
          arch: version["Arch"],
          kernel: version["KernelVersion"],
          go_version: version["GoVersion"]
        }
      end

      def info_summary(info)
        {
          name: info["Name"],
          server_version: info["ServerVersion"],
          operating_system: info["OperatingSystem"],
          architecture: info["Architecture"],
          kernel_version: info["KernelVersion"],
          containers_running: info["ContainersRunning"],
          containers: info["Containers"],
          images: info["Images"],
          cpus: info["NCPU"],
          memory_bytes: info["MemTotal"]
        }
      end

      def container_entry(container)
        {
          id: container["Id"].to_s[0, 12],
          names: Array(container["Names"]).map { |name| name.to_s.sub(%r{\A/}, "") },
          image: container["Image"],
          state: container["State"],
          status: container["Status"],
          ports: Array(container["Ports"]).map do |port|
            {
              private_port: port["PrivatePort"],
              public_port: port["PublicPort"],
              type: port["Type"],
              ip: port["IP"]
            }
          end
        }
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "docker",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def base_result
        {
          url: @raw,
          docker: false,
          authentication_required: false,
          findings: [],
          summary: { total: 0, by_severity: {} },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
