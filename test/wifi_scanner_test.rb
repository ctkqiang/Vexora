# frozen_string_literal: true

require_relative "test_helper"

class WifiScannerTest < Minitest::Test
  AIRPORT_SAMPLE = <<~TEXT
                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)
                    OpenCafe 00:aa:bb:cc:dd:ee -70  11      N  US NONE
                    OpenCafe 66:aa:bb:cc:dd:ee -45  1       Y  US WPA2(PSK/AES/AES)
                     WepGuest 00:aa:bb:cc:dd:ef -72  6       Y  US WEP
                   LegacyWiFi 00:aa:bb:cc:dd:f0 -60  36      Y  US WPA(PSK/TKIP/TKIP)
                    HomeWPA2 00:11:22:33:44:55 -50  36,+1   Y  CN WPA2(PSK/AES/AES)
  TEXT

  NMCLI_SAMPLE = <<~TEXT
    *:HomeWPA2:00\\:11\\:22\\:33\\:44\\:55:36:82:WPA2
     :Coffee\\:Shop:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:64:
  TEXT

  IW_SAMPLE = <<~TEXT
    BSS 00:11:22:33:44:55(on wlan0)
    \tTSF: 123456
    \tfreq: 2437
    \tsignal: -45.00 dBm
    \tcapability: ESS Privacy ShortSlotTime (0x0411)
    \tSSID: TestNet
    \tDS Parameter set: channel 6
    \tRSN:\t * Version: 1
    BSS 66:11:22:33:44:55(on wlan0)
    \tsignal: -70.00 dBm
    \tcapability: ESS ShortSlotTime (0x0401)
    \tSSID: OpenNet
    \tDS Parameter set: channel 11
  TEXT

  PROFILER_SAMPLE = JSON.generate(
    "SPAirPortDataType" => [
      {
        "spairport_airport_interfaces" => [
          {
            "_name" => "en0",
            "spairport_airport_other_local_wireless_networks" => [
              {
                "_name" => "CoffeeShop",
                "spairport_network_channel" => "6 (2GHz, 20MHz)",
                "spairport_signal_noise" => "-65 dBm / -92 dBm",
                "spairport_security_mode" => "spairport_security_mode_none",
                "spairport_network_bssid" => "AA:BB:CC:DD:EE:FF"
              }
            ]
          }
        ]
      }
    ]
  )

  def result(stdout, status: 0, stderr: "")
    Vexora::Command::Result.new(stdout: stdout, stderr: stderr, status: status)
  end

  def test_airport_parser_extracts_networks_and_security
    networks = Vexora::Wifi::Parser.airport(AIRPORT_SAMPLE)

    assert_equal 5, networks.size
    open = networks.find { |network| network[:ssid] == "OpenCafe" }
    assert_equal "00:aa:bb:cc:dd:ee", open[:bssid]
    assert_equal(-70, open[:signal])
    assert_equal 11, open[:channel]
    assert_equal "NONE", open[:security]

    wpa2 = networks.find { |network| network[:ssid] == "HomeWPA2" }
    assert_equal 36, wpa2[:channel]
    assert_equal "WPA2(PSK/AES/AES)", wpa2[:security]
  end

  def test_nmcli_parser_handles_escaped_colons_and_open_networks
    networks = Vexora::Wifi::Parser.nmcli(NMCLI_SAMPLE)

    assert_equal 2, networks.size
    assert_equal "HomeWPA2", networks.first[:ssid]
    assert_equal "00:11:22:33:44:55", networks.first[:bssid]
    assert_equal 82, networks.first[:signal]
    assert_equal "%", networks.first[:signal_unit]
    assert networks.first[:in_use]

    second = networks.last
    assert_equal "Coffee:Shop", second[:ssid]
    assert_equal "OPEN", second[:security]
    refute second[:in_use]
  end

  def test_iw_parser_detects_rsn_and_open_networks
    networks = Vexora::Wifi::Parser.iw(IW_SAMPLE)

    assert_equal 2, networks.size
    wpa = networks.find { |network| network[:ssid] == "TestNet" }
    assert_equal "WPA2", wpa[:security]
    assert_equal 6, wpa[:channel]
    assert_equal(-45, wpa[:signal])

    open = networks.find { |network| network[:ssid] == "OpenNet" }
    assert_equal "OPEN", open[:security]
    assert_equal 11, open[:channel]
  end

  def test_system_profiler_parser_handles_open_network
    networks = Vexora::Wifi::Parser.system_profiler(PROFILER_SAMPLE)

    assert_equal 1, networks.size
    assert_equal "CoffeeShop", networks.first[:ssid]
    assert_equal 6, networks.first[:channel]
    assert_equal(-65, networks.first[:signal])
    assert_equal "OPEN", networks.first[:security]
  end

  def test_scanner_flags_weak_and_duplicate_networks_on_macos
    runner = lambda do |argv|
      if argv.first.include?("airport")
        result(AIRPORT_SAMPLE)
      else
        result("", status: 127, stderr: "not found")
      end
    end

    scan = Vexora::Wifi::Scanner.new("en0", runner: runner, platform: "macos").scan

    assert_equal 5, scan[:network_count]
    assert_equal "airport", scan[:source]
    assert_equal "macos", scan[:platform]
    types = scan[:findings].map { |finding| finding[:type] }
    assert_includes types, "open_wifi_network"
    assert_includes types, "wep_wifi_network"
    assert_includes types, "legacy_wpa_network"
    assert_includes types, "suspicious_ssid_duplicate"
    assert_equal ["T1016", "T1590"], scan[:mitre].map { |technique| technique[:id] }
  end

  def test_scanner_falls_back_to_system_profiler
    runner = lambda do |argv|
      if argv.first.include?("airport")
        result("", status: 1, stderr: "airport unavailable")
      else
        result(PROFILER_SAMPLE)
      end
    end

    scan = Vexora::Wifi::Scanner.new("en0", runner: runner, platform: "macos").scan

    assert_equal "system_profiler", scan[:source]
    assert_equal "OPEN", scan[:networks].first[:security]
    assert_includes scan[:findings].map { |finding| finding[:type] }, "open_wifi_network"
  end

  def test_scanner_uses_nmcli_on_linux
    runner = lambda do |argv|
      if argv.first == "nmcli"
        result(NMCLI_SAMPLE)
      else
        result("", status: 127, stderr: "not found")
      end
    end

    scan = Vexora::Wifi::Scanner.new("wlan0", runner: runner, platform: "linux").scan

    assert_equal "nmcli", scan[:source]
    assert_equal 2, scan[:network_count]
    assert_includes scan[:findings].map { |finding| finding[:type] }, "open_wifi_network"
  end

  def test_scanner_falls_back_to_iw_on_linux
    runner = lambda do |argv|
      case argv.first
      when "nmcli" then result("", status: 127, stderr: "command not found: nmcli")
      when "iw" then result(IW_SAMPLE)
      else result("", status: 127)
      end
    end

    scan = Vexora::Wifi::Scanner.new("wlan0", runner: runner, platform: "linux").scan

    assert_equal "iw", scan[:source]
    assert_equal 2, scan[:network_count]
  end

  def test_scanner_rejects_url_targets
    scan = Vexora::Wifi::Scanner.new("https://example.com", platform: "macos").scan

    assert_match(/TARGET for wifi must be a local interface/, scan[:error])
  end

  def test_scanner_reports_unsupported_platform
    scan = Vexora::Wifi::Scanner.new("local", platform: "windows").scan

    assert_match(/supported on macOS and Linux only/, scan[:error])
  end
end
