# frozen_string_literal: true

require "json"
require "rbconfig"

require "Vexora/command"

module Vexora
  module Wifi
    # Parses the plain-text and JSON outputs of the OS Wi-Fi tools into a
    # common network hash.
    module Parser
      AIRPORT_HEADER = /\A\s*SSID\s+BSSID\b/i.freeze

      module_function

      def airport(text)
        text.to_s.each_line.each_with_object([]) do |line, networks|
          line = line.chomp
          next if line.strip.empty? || line.match?(AIRPORT_HEADER)

          match = line.match(
            /\A\s*(.*?)\s+((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s+(-?\d+)\s+(\d+)(?:,\S+)?\s*(.*)\z/
          )
          next unless match

          tail = match[5].to_s.strip.split(/\s+/)
          tail.shift if tail.first.to_s.match?(/\A(Y|N)\z/)
          tail.shift if tail.first.to_s.match?(/\A(--|[A-Z]{2})\z/)
          security = tail.join(" ").strip

          networks << {
            ssid: match[1].strip,
            bssid: match[2].downcase,
            signal: match[3].to_i,
            signal_unit: "dBm",
            channel: match[4].to_i,
            security: security.empty? ? "OPEN" : security,
            in_use: nil
          }
        end
      end

      def nmcli(text)
        text.to_s.each_line.each_with_object([]) do |line, networks|
          row = line.chomp
          next if row.strip.empty?

          fields = row.split(/(?<!\\):/, -1)
          next if fields.size < 6

          fields = fields.map { |field| unescape(field) }
          ssid = fields[1].to_s.strip
          next if ssid.empty?

          security = fields[5].to_s.strip
          networks << {
            ssid: ssid,
            bssid: fields[2].to_s.downcase,
            signal: fields[4].to_i,
            signal_unit: "%",
            channel: fields[3].to_i,
            security: security.empty? ? "OPEN" : security,
            in_use: fields[0].to_s.strip == "*"
          }
        end
      end

      def iw(text)
        networks = []
        current = nil

        text.to_s.each_line do |line|
          line = line.chomp
          if line.start_with?("BSS ")
            networks << current if current
            bssid = line[/\ABSS\s+([0-9A-Fa-f:]{17})/, 1]
            current = {
              ssid: "",
              bssid: bssid.to_s.downcase,
              signal: nil,
              signal_unit: "dBm",
              channel: nil,
              security: nil,
              in_use: nil
            }
            next
          end
          next unless current

          case line
          when /\A\s+signal:\s*(-?\d+(?:\.\d+)?)/
            current[:signal] = Regexp.last_match(1).to_f.to_i
          when /\A\s+SSID:\s*(.*)\z/
            current[:ssid] = Regexp.last_match(1).to_s.strip
          when /\A\s+DS Parameter set:\s*channel\s+(\d+)/
            current[:channel] = Regexp.last_match(1).to_i
          when /\A\s+RSN:/
            current[:security] = "WPA2"
          when /\A\s+WPA:/
            current[:security] = current[:security] ? "WPA WPA2" : "WPA"
          when /\A\s+capability:.*\bPrivacy\b/
            current[:security] ||= "WEP"
          end
        end
        networks << current if current

        networks.reject { |network| network[:ssid].to_s.empty? }.map do |network|
          network.merge(security: network[:security] || "OPEN")
        end
      end

      def system_profiler(text)
        parsed = JSON.parse(text.to_s)
        networks = []
        collect_profiler_entries(parsed, networks)
        networks.uniq do |network|
          [network[:ssid], network[:bssid], network[:channel], network[:signal], network[:security]]
        end
      rescue JSON::ParserError
        []
      end

      def collect_profiler_entries(node, networks)
        case node
        when Hash
          if node["_name"] && (node.key?("spairport_security_mode") || node.key?("spairport_signal_noise"))
            networks << profiler_network(node)
          end
          node.each_value { |value| collect_profiler_entries(value, networks) }
        when Array
          node.each { |value| collect_profiler_entries(value, networks) }
        end
      end

      def profiler_network(node)
        security = profiler_security(node["spairport_security_mode"])
        signal = node["spairport_signal_noise"].to_s[/-?\d+/].to_i
        channel = node["spairport_network_channel"].to_s[/\d+/].to_i
        bssid = node["spairport_network_bssid"] || node["spairport_network_BSSID"] || node["BSSID"]

        {
          ssid: node["_name"].to_s.strip,
          bssid: bssid.to_s.downcase,
          signal: signal,
          signal_unit: "dBm",
          channel: channel,
          security: security,
          in_use: nil
        }
      end

      def profiler_security(mode)
        value = mode.to_s.downcase
        return "WPA3" if value.include?("wpa3")
        return "WPA WPA2" if value.include?("wpa_wpa2") || value.include?("wpa1_wpa2")
        return "WPA2" if value.include?("wpa2")
        return "WEP" if value.include?("wep")
        return "WPA" if value.include?("wpa")
        return "OPEN" if value.empty? || value.include?("open") || value.include?("none")

        mode.to_s
      end

      def unescape(value)
        value.to_s.gsub(/\\(.)/, '\1')
      end
    end

    # Gathers nearby Wi-Fi networks from the local adapter and flags weak or
    # suspicious security configurations. No frame injection or association is
    # attempted.
    class Scanner
      MITRE = ["T1016", "T1590"].freeze
      LOCAL_TARGET = /\A(?:(?:en|wl|wlan|wlp|eth|wifi|wi-fi|airport)\w*|local|default|auto)\z/i.freeze
      AIRPORT_PATH = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"

      def initialize(target, runner: nil, timeout: 15, platform: nil)
        @target = target.to_s.strip
        @runner = runner
        @timeout = timeout.to_i
        @platform = platform || detect_platform
      end

      def scan
        return { target: @target, error: local_target_error } unless local_target?

        networks, source, error = collect
        return { target: @target, platform: @platform, error: error } if error && networks.empty?

        normalized = networks.map { |network| normalize(network) }.uniq do |network|
          [network[:ssid], network[:bssid], network[:channel], network[:signal], network[:security]]
        end
        findings = build_findings(normalized)

        {
          target: @target,
          platform: @platform,
          source: source,
          network_count: normalized.size,
          networks: normalized,
          findings: findings,
          summary: summarize(findings),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { target: @target, platform: @platform, error: "Wi-Fi scan failed: #{e.message}" }
      end

      private

      def local_target?
        @target.match?(LOCAL_TARGET) || @target.start_with?("scope:")
      end

      def local_target_error
        "TARGET for wifi must be a local interface or scope label (e.g. en0, wlan0, local), not a URL"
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

      def collect
        case @platform
        when "macos" then collect_macos
        when "linux" then collect_linux
        else [ [], nil, "Wi-Fi scanning is supported on macOS and Linux only (detected #{@platform})" ]
        end
      end

      def collect_macos
        errors = []
        airport_result = run([AIRPORT_PATH, "-s"])
        if airport_result && airport_result.success?
          networks = Parser.airport(airport_result.stdout)
          return [networks, "airport", nil] unless networks.empty?
        else
          errors << airport_result.stderr.to_s.strip if airport_result
        end

        profiler_result = run(["system_profiler", "SPAirPortDataType", "-json"])
        if profiler_result && profiler_result.success?
          networks = Parser.system_profiler(profiler_result.stdout)
          return [networks, "system_profiler", nil] unless networks.empty?
        elsif profiler_result
          errors << profiler_result.stderr.to_s.strip
        end

        message = errors.reject(&:empty?).uniq.join("; ")
        message = "No Wi-Fi networks were returned (check Location Services permission on macOS)" if message.empty?
        [ [], nil, "Failed to scan Wi-Fi networks: #{message}" ]
      end

      def collect_linux
        errors = []
        nmcli_result = run(["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
                            "device", "wifi", "list", "--rescan", "yes"])
        if nmcli_result && nmcli_result.success?
          networks = Parser.nmcli(nmcli_result.stdout)
          return [networks, "nmcli", nil] unless networks.empty?
        elsif nmcli_result
          errors << nmcli_result.stderr.to_s.strip
        end

        interface = iw_interface
        if interface
          iw_result = run(["iw", "dev", interface, "scan"])
          if iw_result && iw_result.success?
            networks = Parser.iw(iw_result.stdout)
            return [networks, "iw", nil] unless networks.empty?
          elsif iw_result
            errors << iw_result.stderr.to_s.strip
          end
        end

        message = errors.reject(&:empty?).uniq.join("; ")
        message = "nmcli and iw are unavailable or returned no networks" if message.empty?
        [ [], nil, "Failed to scan Wi-Fi networks: #{message}" ]
      end

      def iw_interface
        return @target if @target.match?(/\A(?:wl|wlan|wlp|en)\w*\z/i)

        result = run(["iw", "dev"])
        return nil unless result && result.success?

        result.stdout[/\A\s*Interface\s+(\S+)/, 1]
      rescue StandardError
        nil
      end

      def normalize(network)
        ssid = network[:ssid].to_s.strip
        security = network[:security].to_s.strip
        {
          ssid: ssid,
          bssid: network[:bssid].to_s.downcase,
          channel: network[:channel],
          signal: network[:signal],
          signal_unit: network[:signal_unit] || "dBm",
          security: security.empty? ? "OPEN" : security,
          in_use: network[:in_use]
        }
      end

      def security_kind(security)
        value = security.to_s.strip
        return "open" if value.empty? || value.match?(/\A(open|none|--|-)\z/i)
        return "wep" if value.match?(/\bWEP\b/i)
        return "wpa3" if value.match?(/WPA3|OWE/i)
        return "legacy_wpa" if value.match?(/TKIP/i) || value.match?(/\bWPA1\b/i) ||
                               (value.match?(/\bWPA\b/i) && !value.match?(/WPA2/i))
        return "wpa2" if value.match?(/WPA2|RSN/i)

        "other"
      end

      def build_findings(networks)
        findings = []

        networks.each do |network|
          label = network[:ssid].empty? ? "(hidden SSID)" : network[:ssid]
          case security_kind(network[:security])
          when "open"
            findings << finding(
              "open_wifi_network", "medium",
              "Open (unencrypted) Wi-Fi network detected: #{label}",
              ssid: network[:ssid], bssid: network[:bssid], security: network[:security]
            )
          when "wep"
            findings << finding(
              "wep_wifi_network", "high",
              "WEP-encrypted Wi-Fi network detected: #{label}",
              ssid: network[:ssid], bssid: network[:bssid], security: network[:security]
            )
          when "legacy_wpa"
            findings << finding(
              "legacy_wpa_network", "medium",
              "Legacy WPA/TKIP Wi-Fi network detected: #{label}",
              ssid: network[:ssid], bssid: network[:bssid], security: network[:security]
            )
          end

          next unless network[:security].match?(/WPS/i)

          findings << finding(
            "wps_enabled", "medium",
            "Wi-Fi network advertises WPS: #{label}",
            ssid: network[:ssid], bssid: network[:bssid], security: network[:security]
          )
        end

        findings.concat(duplicate_ssid_findings(networks))
        findings
      end

      def duplicate_ssid_findings(networks)
        groups = networks.reject { |network| network[:ssid].empty? }.group_by { |network| network[:ssid] }
        groups.each_with_object([]) do |(ssid, group), findings|
          bssids = group.map { |network| network[:bssid] }.reject(&:empty?).uniq
          next if bssids.size < 2

          securities = group.map { |network| network[:security] }.uniq
          next unless securities.size > 1 || securities.any? { |security| security_kind(security) == "open" }

          findings << finding(
            "suspicious_ssid_duplicate", "medium",
            "Multiple access points advertise SSID '#{ssid}' with differing security (possible evil twin)",
            ssid: ssid,
            bssids: bssids,
            securities: securities
          )
        end
      end

      def finding(type, severity, description, extra = {})
        {
          type: type,
          category: "wifi",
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
