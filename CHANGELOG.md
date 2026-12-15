# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `wifi`: local Wi-Fi network inventory (macOS `airport`/`system_profiler`, Linux `nmcli`/`iw`) flagging open, WEP, legacy WPA, WPS, and duplicate-SSID networks.
- `bluetooth`: local Bluetooth adapter and paired/known device inventory (macOS `system_profiler`, Linux `bluetoothctl`) flagging discoverable/pairable states.
- `mdns`: mDNS/DNS-SD service type discovery with SRV/TXT/A resolution.
- `ssdp`: UPnP/SSDP discovery with device description parsing and Internet Gateway flagging.
- `ssh`: SSH banner and KEXINIT algorithm audit flagging SSHv1 and legacy KEX, cipher, MAC, and host-key algorithms.
- `mqtt`: anonymous MQTT 3.1.1 CONNECT check.
- `docker`: unauthenticated Docker Engine API exposure check with container/image/volume/network inventory.
- MITRE ATT&CK mappings for `T1016`, `T1046`, and `T1592.001`.

## [0.1.0] - 2026-12-10

### Added

- Modular Metasploit-style reconnaissance console (`vexora`) with 68 passive, active, network, external enrichment, platform, and aggregator modules.
- Built-in MITRE ATT&CK technique mappings across all modules and findings.
- Stdio Model Context Protocol server (`vexora-mcp`) exposing all modules as MCP tools, plus resources and client configurations.
- RubyGem packaging supporting `gem install Vexora` with both `vexora` and `vexora-mcp` executables.
