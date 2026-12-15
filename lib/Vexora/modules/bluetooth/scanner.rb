# frozen_string_literal: true

require "json"
require "rbconfig"

require "Vexora/command"

module Vexora
  module Bluetooth
    # Parses macOS `system_profiler` JSON and Linux `bluetoothctl` output into
    # a common adapter/device model.
    module Parser
      module_function

      def system_profiler(text)
        data = JSON.parse(text.to_s)
        root = data["SPBluetoothDataType"]
        entries = root.is_a?(Array) ? root : [root].compact
        adapters = []
        devices = []

        entries.each do |entry|
          next unless entry.is_a?(Hash)

          props = entry["controller_properties"]
          props = entry.select { |key, _value| key.to_s.start_with?("controller_") } unless props.is_a?(Hash)
          next if props.empty?

          adapters << {
            address: props["controller_address"],
            name: nil,
            state: normalize_state(props["controller_state"]),
            chipset: props["controller_chipset"],
            firmware: props["controller_firmwareVersion"],
            vendor_id: props["controller_vendorID"],
            product_id: props["controller_productID"],
            discoverable: truthy?(props["controller_discoverable"]),
            connectable: truthy?(props["controller_connectable"]),
            pairable: truthy?(props["controller_pairable"])
          }

          collect_devices(entry["device_connected"], true, devices)
          collect_devices(entry["device_not_connected"], false, devices)
        end

        { adapters: adapters, devices: devices }
      rescue JSON::ParserError
        { adapters: [], devices: [] }
      end

      def bluetoothctl(show_text, devices_text, connected_text = nil)
        adapters = parse_controllers(show_text)
        connected = connected_addresses(connected_text)
        devices = parse_devices(devices_text).map do |device|
          device.merge(connected: connected.include?(device[:address]))
        end
        { adapters: adapters, devices: devices }
      end

      def parse_controllers(text)
        controllers = []
        current = nil

        text.to_s.each_line do |line|
          line = line.chomp
          if (match = line.match(/\AController\s+([0-9A-Fa-f:]{17})/))
            current = {
              address: match[1].downcase,
              name: nil,
              state: nil,
              chipset: nil,
              firmware: nil,
              vendor_id: nil,
              product_id: nil,
              discoverable: false,
              connectable: false,
              pairable: false
            }
            controllers << current
            next
          end
          next unless current

          match = line.match(/\A\s+([^:]+):\s*(.*?)\s*\z/)
          next unless match

          key = match[1].strip.downcase
          value = match[2]
          case key
          when "alias", "name"
            current[:name] = value unless current[:name]
          when "powered"
            current[:state] = value.casecmp("yes").zero? ? "on" : "off"
          when "discoverable"
            current[:discoverable] = value.casecmp("yes").zero?
          when "pairable"
            current[:pairable] = value.casecmp("yes").zero?
          when "class"
            current[:class] = value
          end
        end

        controllers
      end

      def parse_devices(text)
        text.to_s.each_line.each_with_object([]) do |line, devices|
          match = line.chomp.match(/\ADevice\s+([0-9A-Fa-f:]{17})\s*(.*)\z/)
          next unless match

          devices << {
            name: match[2].to_s.strip,
            address: match[1].downcase,
            connected: false
          }
        end
      end

      def connected_addresses(text)
        parse_devices(text).map { |device| device[:address] }
      end

      def collect_devices(list, connected, devices)
        Array(list).each do |group|
          next unless group.is_a?(Hash)

          group.each do |name, info|
            next unless info.is_a?(Hash)

            devices << {
              name: name.to_s,
              address: info["device_address"].to_s.downcase,
              connected: connected,
              vendor_id: info["device_vendorID"],
              product_id: info["device_productID"],
              firmware: info["device_firmwareVersion"],
              minor_type: info["device_minorType"]
            }
          end
        end
      end

      def normalize_state(value)
        raw = value.to_s.downcase
        return "on" if raw.include?("on")
        return "off" if raw.include?("off")

        value
      end

      def truthy?(value)
        return true if value == true

        value.to_s.match?(/\A(attrib_(?:yes|on)|yes|on|true|1)\z/i)
      end
    end

    # Reads local Bluetooth adapter state and paired/known devices. It never
    # initiates pairing, connects to devices, or changes adapter settings.
    class Scanner
      MITRE = ["T1016", "T1592.001"].freeze
      LOCAL_TARGET = /\A(?:(?:hci|bnep|bluetooth)\w*|local|default|auto)\z/i.freeze

      def initialize(target, runner: nil, timeout: 15, platform: nil)
        @target = target.to_s.strip
        @runner = runner
        @timeout = timeout.to_i
        @platform = platform || detect_platform
      end

      def scan
        return { target: @target, error: local_target_error } unless local_target?

        case @platform
        when "macos" then scan_macos
        when "linux" then scan_linux
        else
          { target: @target, platform: @platform,
            error: "Bluetooth inventory is supported on macOS and Linux only (detected #{@platform})" }
        end
      rescue StandardError => e
        { target: @target, platform: @platform, error: "Bluetooth inventory failed: #{e.message}" }
      end

      private

      def local_target?
        @target.match?(LOCAL_TARGET) || @target.start_with?("scope:")
      end

      def local_target_error
        "TARGET for bluetooth must be a local adapter or scope label (e.g. hci0, default), not a URL"
      end

      def detect_platform
        host = RbConfig::CONFIG["host_os"].to_s
        return "macos" if host.match?(/darwin/i)
        return "linux" if host.match?(/linux/i)

        host
      end

      def run(argv)
        if @runner
          @runner.call(argv)
        else
          Vexora::Command.run(argv, timeout: @timeout)
        end
      end

      def scan_macos
        result = run(["system_profiler", "SPBluetoothDataType", "-json"])
        return failure("Failed to read Bluetooth state", result) unless result && result.success?

        parsed = Parser.system_profiler(result.stdout)
        if parsed[:adapters].empty? && result.stdout.to_s.strip.empty?
          return failure("Failed to read Bluetooth state", result)
        end

        build_result(parsed, "system_profiler")
      end

      def scan_linux
        show_result = run(["bluetoothctl", "show"])
        return failure("Failed to read Bluetooth state", show_result) unless show_result && show_result.success?

        devices_result = run(["bluetoothctl", "devices"])
        devices_text = devices_result && devices_result.success? ? devices_result.stdout : ""
        connected_result = run(["bluetoothctl", "devices", "Connected"])
        connected_text = connected_result && connected_result.success? ? connected_result.stdout : nil

        parsed = Parser.bluetoothctl(show_result.stdout, devices_text, connected_text)
        if parsed[:adapters].empty?
          return { target: @target, platform: @platform, source: "bluetoothctl",
                   error: "No Bluetooth controller found via bluetoothctl" }
        end

        build_result(parsed, "bluetoothctl")
      end

      def failure(prefix, result)
        stderr = result && result.stderr.to_s.strip
        message = stderr.nil? || stderr.empty? ? prefix : "#{prefix}: #{stderr}"
        { target: @target, platform: @platform, error: message }
      end

      def build_result(parsed, source)
        adapters = parsed[:adapters]
        devices = parsed[:devices]
        findings = build_findings(adapters)

        {
          target: @target,
          platform: @platform,
          source: source,
          adapters: adapters,
          adapter_count: adapters.size,
          devices: devices,
          device_count: devices.size,
          findings: findings,
          summary: summarize(findings),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def build_findings(adapters)
        findings = []
        adapters.each do |adapter|
          label = adapter[:name] || adapter[:address] || "adapter"
          if adapter[:discoverable]
            findings << finding(
              "bluetooth_discoverable", "low",
              "Bluetooth adapter #{label} is discoverable",
              adapter: adapter[:address]
            )
          end
          next unless adapter[:discoverable] && adapter[:pairable]

          findings << finding(
            "bluetooth_open_for_pairing", "medium",
            "Bluetooth adapter #{label} is both discoverable and pairable",
            adapter: adapter[:address]
          )
        end
        findings
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "bluetooth",
          severity: severity,
          description: description
        }.merge(extra).merge(mitre: Vexora::Mitre.techniques(MITRE))
      end

      def summarize(findings)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }
        { total: findings.size, by_severity: by_severity }
      end
    end
  end
end
