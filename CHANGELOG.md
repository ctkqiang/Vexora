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
- `vcs_dirs`: exposed Subversion/Mercurial/Bazaar/CVS/Darcs metadata probing with soft-404 calibration.
- `backup_files`: exposed backup archives, database dumps, SQLite files and editor/config backup probing with soft-404 calibration.
- `spring_actuator`: Spring Boot Actuator discovery via `/actuator` links and legacy paths, flagging exposed env, heapdump, jolokia, configprops, gateway routes and related endpoints.
- `k8s_dashboard`: Kubernetes Dashboard fingerprinting and unauthenticated namespace/me/settings API checks.
- `grafana`: Grafana fingerprinting, version disclosure and anonymous search/datasource/user API checks.
- `kibana`: Kibana fingerprinting, version/status disclosure and unauthenticated spaces/saved-objects checks.
- `prometheus`: Prometheus fingerprinting and exposed buildinfo, scrape config, targets and rules checks.
- `questdb`: QuestDB detection on port 9000 with version disclosure and a read-only `SELECT 1` `/exec` canary.
- `exposed_services`: curated multi-port service scan with HTTP fingerprinting and unauthenticated Redis/Memcached/Elasticsearch/Docker checks.
- `ii2bleed`: GET-only HTTP/2 multi-range probe for IIS2Bleed (CVE-2026-145705) that detects wrapped `Content-Range` markers and extracts leaked `web.config` `machineKey`, `connectionStrings`, `pages` and framework settings.
- `keycloak_version`: passive GET-only Keycloak fingerprint/version check that flags CVE-2026-18963 affected ranges (26.0.0–26.4.14, 26.5.0–26.6.5, 26.7.0–26.7.1) without exercising the reset-credentials flow or modifying accounts.
- MITRE ATT&CK mappings for `T1016`, `T1046`, and `T1592.001`.
- GitHub Actions CI/release workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`) covering Ruby 2.6–4.0 on Linux plus macOS/Windows, gem publishing and GitHub Release assets.
- GitLab CI pipeline (`.gitlab-ci.yml`) with tests, gem/binary builds, Generic Package Registry uploads and tag-triggered releases.
- Universal cross-platform single-file binaries via OCRAN + CosmoRuby (`script/build-binaries.sh`, `make binaries`) producing `vexora`/`vexora-mcp` `.com` executables for Linux, macOS and Windows.
- MCP server upgrades: `search_modules` and `run_modules` utility tools (6 utility tools / 90 tools total), resource templates for `vexora://modules/{module}` and `vexora://mitre/{technique}`, version/changelog resources, and `web_recon`/`exposed_panels_recon`/`local_radio_recon` prompts.

### Changed

- Secret-oriented modules (`secrets`, `firebase`, `jwt`, `dot_git`) now return raw values by default; set `REDACT=true` to restore masking of secret values, sensitive JWT claims/signatures and embedded remote URL credentials.

### Fixed

- Removed `cgi` and `base64` stdlib requires so the suite runs cleanly on Ruby 4.0 Bundler-isolated installs (use `URI` encoding, `pack`/`unpack`, and a local HTML entity unescaper instead).
- Autocorrected RuboCop offenses across the codebase and pinned RuboCop 1.93.0 in CI so the lint job passes cleanly.

## [0.1.0] - 2026-12-10

### Added

- Modular Metasploit-style reconnaissance console (`vexora`) with 68 passive, active, network, external enrichment, platform, and aggregator modules.
- Built-in MITRE ATT&CK technique mappings across all modules and findings.
- Stdio Model Context Protocol server (`vexora-mcp`) exposing all modules as MCP tools, plus resources and client configurations.
- RubyGem packaging supporting `gem install Vexora` with both `vexora` and `vexora-mcp` executables.
