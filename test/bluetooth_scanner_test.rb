# frozen_string_literal: true

require_relative "test_helper"

class BluetoothScannerTest < Minitest::Test
  PROFILER_SAMPLE = JSON.generate(
    "SPBluetoothDataType" => [
      {
        "controller_properties" => {
          "controller_address" => "AA:BB:CC:DD:EE:FF",
          "controller_state" => "attrib_on",
          "controller_chipset" => "BCM_4388",
          "controller_firmwareVersion" => "1.2.3",
          "controller_vendorID" => "0x004C",
          "controller_productID" => "0x0001",
          "controller_discoverable" => "attrib_yes",
          "controller_connectable" => "attrib_yes",
          "controller_pairable" => "attrib_yes"
        },
        "device_connected" => [
          {
            "Keyboard" => {
              "device_address" => "11:22:33:44:55:66",
              "device_minorType" => "Keyboard",
              "device_vendorID" => "0x05AC",
              "device_productID" => "0x0250"
            }
          }
        ],
        "device_not_connected" => [
          {
            "Headphones" => {
              "device_address" => "66:55:44:33:22:11",
              "device_minorType" => "Headphones"
            }
          }
        ]
      }
    ]
  )

  SHOW_SAMPLE = <<~TEXT
    Controller 00:11:22:33:44:55 (public)
    \tName: test-host
    \tAlias: test-host
    \tClass: 0x006c010c
    \tPowered: yes
    \tDiscoverable: no
    \tPairable: yes
  TEXT

  DEVICES_SAMPLE = <<~TEXT
    Device 11:22:33:44:55:66 Keyboard
    Device 66:55:44:33:22:11 Headphones
  TEXT

  CONNECTED_SAMPLE = "Device 11:22:33:44:55:66 Keyboard\n"

  def result(stdout, status: 0, stderr: "")
    Vexora::Command::Result.new(stdout: stdout, stderr: stderr, status: status)
  end

  def test_system_profiler_parser_extracts_adapters_and_devices
    parsed = Vexora::Bluetooth::Parser.system_profiler(PROFILER_SAMPLE)

    assert_equal 1, parsed[:adapters].size
    adapter = parsed[:adapters].first
    assert_equal "AA:BB:CC:DD:EE:FF", adapter[:address]
    assert_equal "on", adapter[:state]
    assert adapter[:discoverable]
    assert adapter[:pairable]

    assert_equal 2, parsed[:devices].size
    keyboard = parsed[:devices].find { |device| device[:name] == "Keyboard" }
    assert keyboard[:connected]
    assert_equal "11:22:33:44:55:66", keyboard[:address]
    headphones = parsed[:devices].find { |device| device[:name] == "Headphones" }
    refute headphones[:connected]
  end

  def test_bluetoothctl_parser_marks_connected_devices
    parsed = Vexora::Bluetooth::Parser.bluetoothctl(SHOW_SAMPLE, DEVICES_SAMPLE, CONNECTED_SAMPLE)

    assert_equal 1, parsed[:adapters].size
    adapter = parsed[:adapters].first
    assert_equal "00:11:22:33:44:55", adapter[:address]
    assert_equal "test-host", adapter[:name]
    assert_equal "on", adapter[:state]
    refute adapter[:discoverable]
    assert adapter[:pairable]

    assert_equal 2, parsed[:devices].size
    assert parsed[:devices].find { |device| device[:name] == "Keyboard" }[:connected]
    refute parsed[:devices].find { |device| device[:name] == "Headphones" }[:connected]
  end

  def test_scanner_flags_discoverable_and_pairable_adapter_on_macos
    runner = ->(_argv) { result(PROFILER_SAMPLE) }

    scan = Vexora::Bluetooth::Scanner.new("default", runner: runner, platform: "macos").scan

    assert_equal "macos", scan[:platform]
    assert_equal "system_profiler", scan[:source]
    assert_equal 1, scan[:adapter_count]
    assert_equal 2, scan[:device_count]
    types = scan[:findings].map { |finding| finding[:type] }
    assert_includes types, "bluetooth_discoverable"
    assert_includes types, "bluetooth_open_for_pairing"
    assert_equal ["T1016", "T1592.001"], scan[:mitre].map { |technique| technique[:id] }
  end

  def test_scanner_inventories_bluez_on_linux
    runner = lambda do |argv|
      if argv == ["bluetoothctl", "show"]
        result(SHOW_SAMPLE)
      elsif argv == ["bluetoothctl", "devices"]
        result(DEVICES_SAMPLE)
      elsif argv == ["bluetoothctl", "devices", "Connected"]
        result(CONNECTED_SAMPLE)
      else
        result("", status: 127)
      end
    end

    scan = Vexora::Bluetooth::Scanner.new("hci0", runner: runner, platform: "linux").scan

    assert_equal "bluetoothctl", scan[:source]
    assert_equal 2, scan[:device_count]
    refute_includes scan[:findings].map { |finding| finding[:type] }, "bluetooth_discoverable"
    assert_equal "test-host", scan[:adapters].first[:name]
  end

  def test_scanner_rejects_url_targets
    scan = Vexora::Bluetooth::Scanner.new("https://example.com", platform: "macos").scan

    assert_match(/TARGET for bluetooth must be a local adapter/, scan[:error])
  end

  def test_scanner_reports_unsupported_platform
    scan = Vexora::Bluetooth::Scanner.new("default", platform: "windows").scan

    assert_match(/supported on macOS and Linux only/, scan[:error])
  end

  def test_scanner_reports_command_failure
    runner = ->(_argv) { result("", status: 1, stderr: "bluetooth unavailable") }

    scan = Vexora::Bluetooth::Scanner.new("default", runner: runner, platform: "macos").scan

    assert_match(/Failed to read Bluetooth state: bluetooth unavailable/, scan[:error])
  end
end
