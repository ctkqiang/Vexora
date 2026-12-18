# Vexora

> **English** | [简体中文](README_ZH.md)

<p align="center">
  <code>86 Recon Modules</code> · <code>MITRE ATT&amp;CK</code> · <code>MCP Server</code> · <code>RubyGems</code> · Ruby 2.6+ · zero runtime dependencies
</p>

<p align="center">
  <a href="https://rubygems.org/gems/Vexora"><img src="https://img.shields.io/gem/v/Vexora?color=red&label=rubygems" alt="RubyGems"></a>
  <img src="https://img.shields.io/badge/ruby-%3E%3D%202.6-CC342D" alt="Ruby >= 2.6">
  <img src="https://img.shields.io/badge/modules-86-0A66C2" alt="86 Modules">
  <img src="https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-8A2BE2" alt="MCP Server">
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License"></a>
</p>

`Vexora` is a modular reconnaissance console and **Model Context Protocol (MCP)** server for authorized security testing: passive page/script inspection, response-header auditing, active probing, TLS/DNS checks, threat-intelligence enrichment, and platform-specific enumeration — all behind one Metasploit-style CLI and stdio MCP server.

- **Zero runtime dependencies**: built entirely on the Ruby standard library (`Ruby >= 2.6.0`); install with a single `gem install Vexora` and run anywhere Ruby runs.
- **86 modular scanners across 9 categories**: passive DOM/script/secret harvesting, HTTP security headers, bounded active probing (VCS metadata, backup files, sensitive paths, IIS2Bleed HTTP/2 range leak), TLS/DNS and LAN service discovery (mDNS, SSDP, SSH, MQTT), public threat-intel enrichment (crt.sh, Wayback, RDAP, Shodan, Censys, NVD), platform fingerprinting (GitHub, GitLab, WordPress, AWS, Azure, Jenkins, Datadog, Docker, Keycloak), exposed admin panels and services (Spring Boot Actuator, Grafana, Kibana, Prometheus, QuestDB, Kubernetes Dashboard, port/service scan), local Wi-Fi/Bluetooth radio inventory, and full-run aggregators.
- **Metasploit-style console & scriptable CLI**: drive modules interactively with `use` / `set` / `run`, chain one-liners with `vexora -x "..."`, or automate engagements from resource scripts with `vexora -r recon.rc`.
- **Built-in MITRE ATT&CK mapping**: 31 ATT&CK techniques in a single source of truth (`lib/Vexora/mitre.rb`), automatically attached to every module result and individual finding with resolved names and tactics.
- **Callable by LLMs (`vexora-mcp`)**: ships a dependency-free MCP stdio server exposing **92 tools** (all 86 modules + 6 utility tools with `ToolAnnotations` and `structuredContent`), 5 read-only Resources, 2 resource templates, and 4 guided Prompts — plug straight into Claude Code, Claude Desktop, Cursor, Trae, OpenCode, VS Code/Copilot, Windsurf, Cline, Roo Code, or Zed.
- **Safe & high-signal by design**: secret values and JWT claims are returned verbatim by default for authorized testing; set `REDACT=true` on `secrets`, `firebase`, `jwt`, or `dot_git` to mask values, signatures, or embedded remote credentials. Active probes use non-destructive canaries (`recon-tool-canary.example`); path probing calibrates against soft-404 catch-alls; API-key modules fail loudly rather than silently returning empty results.
- **Paper trail & clean terminal ergonomics**: `all` streams per-module progress and writes a verbose JSON log to `out/{timestamp}_{target}.log`; ANSI colour is enabled on TTYs and automatically falls back to plain text on pipes or when `NO_COLOR` is set.

> ⚠️ Use only against targets you own or have **explicit written authorization** to assess. Active probing, enumeration, and external queries generate traffic logged by target infrastructure and WAFs.

---

## Installation

### RubyGems (recommended)

```bash
gem install Vexora
vexora --version
```

Installing the gem puts both `vexora` (interactive/scriptable CLI console) and `vexora-mcp` (MCP stdio server) on your `PATH`.

### Bundler (`Gemfile`)

```ruby
gem "Vexora"
```

```bash
bundle install
```

Or track the `main` branch directly from GitHub:

```ruby
gem "Vexora", github: "ctkqiang/Vexora"
```

### Build from source

```bash
git clone https://github.com/ctkqiang/Vexora
cd Vexora
make install          # builds pkg/Vexora-<version>.gem and installs locally
# or manually:
gem build Vexora.gemspec
gem install ./Vexora-*.gem
```

You can also run directly from a local checkout without installing the gem:

```bash
ruby -Ilib exe/vexora
ruby -Ilib exe/vexora-mcp
```

### Optional API keys

Core passive, active, network, and platform modules require no keys. Optional environment variables unlock rate-limited or credentialed enrichment modules:

| Environment Variable | Module | Purpose |
| --- | --- | --- |
| `GITHUB_TOKEN` | `github` | Raises GitHub REST API rate limits (alternative to `set TOKEN`) |
| `SHODAN_API_KEY` | `shodan` | Queries Shodan host banners, open ports, and CVEs |
| `CENSYS_API_ID` + `CENSYS_API_SECRET` | `censys` | Queries Censys host services and certificate metadata |

---

## Quick Start

```bash
vexora                                                          # interactive console
vexora --version                                                # print version
vexora -x "show modules"                                        # list all 86 modules
vexora -x "use secrets; set TARGET https://example.com; run"    # run a single module
vexora -x "use gitlab; set TARGET https://gitlab.example.com; run"
vexora -x "use wordpress; set TARGET https://example.com; run"
vexora -x "use rdap; set TARGET example.com; run"
vexora -x "use wifi; set TARGET en0; run"                       # local Wi-Fi inventory
vexora -x "use bluetooth; set TARGET default; run"              # local Bluetooth inventory
vexora -x "use ssh; set TARGET host.example.com; run"           # SSH banner/algorithm audit
vexora -x "use docker; set TARGET http://127.0.0.1:2375; run"   # Docker API exposure check
vexora -x "use spring_actuator; set TARGET https://example.com; run"
vexora -x "use grafana; set TARGET http://127.0.0.1:3000; run"
vexora -x "use questdb; set TARGET 127.0.0.1; run"
vexora -x "use all; set TARGET https://example.com; set SKIP shodan,censys,wifi,bluetooth; run"
vexora -r recon.rc                                              # execute a resource script
```

---

## Console & CLI

Launching `vexora` opens an interactive Metasploit-style session with syntax-highlighted JSON output:

```text
╭──────────────────────────────────────────────────────╮
│ V E X O R A                                          │
│ reconnaissance console  ·  v0.1.0                    │
╰──────────────────────────────────────────────────────╯

vexora ❯ use datadog
✔ Using datadog

vexora (datadog) ❯ show options

  Module options (datadog)
  ────────────────────────────────────────────────────────────────────────────────────────
  Name              Current Setting       Required  Description
  TARGET            (unset)               yes       Target URL to scan
  MAX_REDIRECTS     5                     no        Maximum number of redirects to follow

vexora (datadog) ❯ set TARGET https://example.com
TARGET => https://example.com

vexora (datadog) ❯ run
```

### Console commands

| Command | Description |
| --- | --- |
| `show modules` | List all 86 available reconnaissance modules |
| `use <module>` | Select a module |
| `show options` | Show options, current settings, and defaults for the selected module |
| `set <OPTION> <value>` | Set a module option |
| `unset <OPTION>` | Clear a module option back to unset/default |
| `run` / `exploit` | Validate required options and run the selected module |
| `back` | Deselect the current module |
| `help` / `?` | Show console command help |
| `exit` / `quit` | Exit the console |

### CLI flags

| Flag | Description |
| --- | --- |
| `-x, --execute SCRIPT` | Run semicolon-separated console commands and exit |
| `-r, --resource FILE` | Execute console commands from a `.rc` file and exit |
| `-v, --version` | Print the installed Vexora version and exit |
| `-h, --help` | Print CLI usage help and exit |

### Display behaviour

- **TTY-aware ANSI colour**: prompts, tables, status markers (`✔`, `✖`, `[-]`), and JSON keys/strings/booleans/numbers are syntax-highlighted on an interactive TTY.
- **Script-friendly plain text**: piping output (`vexora -x "..." | jq .`) or setting `NO_COLOR=1` automatically disables ANSI escape sequences so downstream parsers receive clean JSON.

---

## Module Catalogue

Vexora ships **86 modules** grouped into 9 categories. Every module accepts `TARGET`; additional options are optional and documented via `show options`. Local radio modules (`wifi`, `bluetooth`) expect a local interface or scope label as `TARGET` (e.g. `en0`, `hci0`, `local`) and reject URLs, so skip them in remote aggregate runs with `SKIP wifi,bluetooth`. Existing `github`, `jenkins`, `swagger` and `dot_git` modules remain available; `vcs_dirs` and `backup_files` complement them with non-Git VCS metadata and backup/dump discovery.

| Group | Count | Modules | What they do |
| --- | :---: | --- | --- |
| **Passive (page & scripts)** | 20 | `secrets`, `security_headers`, `cookies`, `tech_fingerprint`, `sri`, `source_maps`, `endpoints`, `firebase`, `cloud_buckets`, `third_parties`, `pii`, `comments`, `verbose_errors`, `mixed_content`, `websocket_endpoints`, `spa_routes`, `forms`, `dom_sinks`, `jwt`, `postmessage` | Fetch the target page and its same-origin scripts, then analyse response markup, headers, and client-side JavaScript. |
| **Response headers** | 5 | `waf_cdn`, `cors`, `csp`, `cache_headers`, `redirects` | Fingerprint WAF/CDN/cache layers and flag weak CORS, CSP, caching, and redirect policies. |
| **Active probing** | 22 | `sensitive_paths`, `api_docs`, `http_methods`, `robots`, `well_known`, `api_versions`, `swagger`, `graphql_schema`, `open_redirect`, `host_header`, `method_override`, `crawler`, `dot_git`, `gitlab`, `gitlab_api`, `gitlab_ci`, `crossdomain`, `security_txt`, `sitemap`, `vcs_dirs`, `backup_files`, `ii2bleed` | Send a small, bounded set of HTTP requests to discover sensitive files, VCS metadata, backup archives/dumps, API schemas, metadata documents, and header/redirect/method-override behaviours, and detect IIS2Bleed HTTP/2 range over-reads with GET-only probes. |
| **Network / TLS / DNS / Services** | 11 | `tls`, `tls_deep`, `dns_records`, `dnssec`, `mx_provider`, `zone_transfer`, `subdomain_takeover`, `mdns`, `ssdp`, `ssh`, `mqtt` | Inspect TLS certificates and deprecated protocols, resolve DNS records, evaluate SPF/DMARC/DNSSEC/MX posture, test AXFR zone transfers, flag dangling CNAMEs, discover mDNS/SSDP/UPnP services on the local link, audit SSH banner/KEXINIT algorithms, and check MQTT brokers for anonymous access. |
| **External enrichment** | 9 | `subdomains`, `cert_transparency`, `wayback`, `favicon`, `passive_dns`, `shodan`, `censys`, `known_vulns`, `rdap` | Query public data sources (crt.sh, Wayback Machine, passive DNS, Shodan, Censys, RDAP, NVD) or compute pivot hashes (`mmh3` / MD5 / SHA256). |
| **Platform** | 8 | `datadog`, `github`, `wordpress`, `aws`, `azure`, `jenkins`, `docker`, `keycloak_version` | Fingerprint target platforms and enumerate their unauthenticated surface: Datadog SDKs/tokens, GitHub org/repo metadata, WordPress endpoints, public S3/Azure buckets, Jenkins consoles, Docker Engine APIs, and passive Keycloak version/CVE-2026-18963 exposure checks. |
| **Exposed services & panels** | 7 | `exposed_services`, `spring_actuator`, `grafana`, `k8s_dashboard`, `kibana`, `prometheus`, `questdb` | Fingerprint exposed admin/data services and probe unauthenticated APIs: Spring Boot Actuator (including legacy paths), Grafana, Kibana, Prometheus, QuestDB (port 9000), Kubernetes Dashboard, plus a curated multi-port service scan with Redis/Memcached/Elasticsearch/Docker checks. |
| **Local host & radio** | 2 | `wifi`, `bluetooth` | Inventory local radios without modifying them: nearby Wi-Fi security posture (open/WEP/legacy WPA/WPS, duplicate SSIDs) and Bluetooth adapter/paired-device state (discoverable/pairable). |
| **Aggregator** | 2 | `report`, `all` | Run every non-aggregator module against a target and aggregate findings. `all` also streams progress and writes a verbose log to `out/{timestamp}_{target}.log`. |

<details>
<summary><strong>Full 86-module reference (click to expand)</strong></summary>

| Module | Description |
| --- | --- |
| `all` | Run every module and write a verbose log to `out/{timestamp}_{target}.log`. |
| `api_docs` | Discover exposed API documentation (Swagger/OpenAPI) and GraphQL endpoints. |
| `api_versions` | Probe common API version roots (`/api/v1`, `/v2`, `/rest`) for reachable APIs. |
| `aws` | Find S3 bucket references and test them for public listing; inventory CloudFront. |
| `azure` | Find Azure blob containers and App Service references; test blobs for public listing. |
| `backup_files` | Probe exposed backup archives, database dumps, SQLite files and editor/config backup copies with soft-404 calibration. |
| `bluetooth` | Inventory the local Bluetooth adapter and paired/known devices; flag discoverable and pairable states. |
| `cache_headers` | Analyse `Cache-Control` / `Vary` / `Age` headers for cache poisoning and leakage risk. |
| `censys` | Look up a host on Censys for exposed services and certificates. |
| `cert_transparency` | Query certificate transparency logs for issuers, validity windows, and SANs. |
| `cloud_buckets` | Find references to S3, GCS, Azure, and Spaces buckets in the page and its scripts. |
| `comments` | Surface interesting HTML/JavaScript comments (TODOs, internal hosts, secret hints). |
| `cookies` | Inspect `Set-Cookie` attributes for missing `Secure` / `HttpOnly` / `SameSite` flags. |
| `cors` | Inspect CORS headers for wildcard, null, and reflected-origin misconfigurations. |
| `crawler` | Crawl a bounded number of same-origin pages and inventory discovered links. |
| `crossdomain` | Fetch `crossdomain.xml` / `clientaccesspolicy.xml` and flag wildcard cross-domain grants. |
| `csp` | Parse `Content-Security-Policy` and flag unsafe directives and gaps. |
| `datadog` | Detect Datadog client-side SDKs, intake endpoints, and exposed client tokens. |
| `dns_records` | Collect DNS records (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`) and SPF/DMARC posture. |
| `dnssec` | Check whether the domain publishes DNSSEC records (`DNSKEY` / `DS`). |
| `docker` | Probe the Docker Engine API for unauthenticated access and inventory containers, images, volumes, and networks. |
| `dom_sinks` | Map dangerous JavaScript sinks (`innerHTML`, `eval`, `document.write`) as a DOM-XSS surface. |
| `dot_git` | Detect an exposed `/.git/` directory and report artefacts that leak the repository. |
| `endpoints` | Harvest API endpoints and internal paths from the page and its scripts. |
| `exposed_services` | Scan curated admin/database/cache/web ports, fingerprint HTTP services, and flag unauthenticated Redis/Memcached/Elasticsearch/Docker surfaces. |
| `favicon` | Fetch the favicon and compute hashes (Shodan-style `mmh3`, MD5, SHA256) for pivoting. |
| `firebase` | Detect exposed Firebase configuration and flag it for rules verification. |
| `forms` | Inventory HTML forms and flag missing CSRF tokens and insecure actions. |
| `github` | Enumerate a GitHub organization or repository: public repos, workflows, and security posture. |
| `gitlab` | Fingerprint a self-hosted GitLab instance and enumerate its unauthenticated surface. |
| `gitlab_api` | Probe GitLab API v4 for endpoints that answer without authentication. |
| `gitlab_ci` | Detect an exposed `.gitlab-ci.yml` and summarise leaked jobs, includes, and variables. |
| `grafana` | Fingerprint Grafana, disclose its version, and check for anonymous access to dashboards, datasources, and users. |
| `graphql_schema` | Detect GraphQL endpoints and dump the schema when introspection is enabled. |
| `host_header` | Send spoofed `Host` / forwarding headers and detect reflection (host header injection). |
| `http_methods` | Enumerate allowed HTTP methods (`OPTIONS` / `TRACE` / `HEAD`) and flag dangerous ones. |
| `ii2bleed` | Detect IIS2Bleed (CVE-2026-145705) HTTP/2 multi-range over-read, prime `/WEB~1.CON`, and extract leaked `web.config`/`machineKey` evidence (GET-only). |
| `jenkins` | Fingerprint Jenkins and probe the API, login, manage, and script-console surfaces. |
| `jwt` | Find JWTs in the page and its scripts, then decode header and claims. |
| `k8s_dashboard` | Fingerprint the Kubernetes Dashboard and probe its API for unauthenticated namespace, user, and settings access. |
| `keycloak_version` | Fingerprint Keycloak, extract any disclosed version, and flag CVE-2026-18963 affected ranges (passive GET-only; no reset flow or account changes). |
| `kibana` | Fingerprint Kibana, disclose its version, and check whether spaces and saved objects answer without authentication. |
| `known_vulns` | Fingerprint the target, then look up known CVEs for detected software versions via NVD. |
| `mdns` | Discover mDNS/DNS-SD service types and resolved instances advertised by a host on the local link. |
| `method_override` | Detect servers that honour `X-HTTP-Method-Override` (method override abuse). |
| `mixed_content` | Flag insecure `http://` resources loaded from an `https://` page. |
| `mqtt` | Send an anonymous MQTT 3.1.1 CONNECT and flag brokers that accept unauthenticated clients. |
| `mx_provider` | Resolve `MX` records and attribute the domain to a mail provider. |
| `open_redirect` | Test common redirect parameters for open-redirect behaviour. |
| `passive_dns` | Look up hostnames for a domain through a passive DNS source. |
| `pii` | Harvest email addresses and phone numbers exposed in the page and its scripts. |
| `postmessage` | Inventory `postMessage` calls and `message` listeners; flag wildcards and missing origin checks. |
| `prometheus` | Fingerprint Prometheus and check whether buildinfo, scrape config, targets, and alert rules are exposed without auth. |
| `questdb` | Detect QuestDB on port 9000, disclose its version, and test a read-only `SELECT 1` against `/exec` when detected. |
| `rdap` | Look up domain and IP registration data (registrar, dates, statuses, nameservers). |
| `redirects` | Follow the redirect chain and flag HTTP hops, external redirects, and long chains. |
| `report` | Run every other module against a target and aggregate the results. |
| `robots` | Parse `robots.txt` and `sitemap.xml` for hidden paths and endpoint hints. |
| `secrets` | Scan a target page and its same-origin scripts for exposed secrets and credentials. |
| `security_headers` | Check for missing or weak HTTP security headers. |
| `security_txt` | Parse RFC 9116 `security.txt` for contacts, expiry, policy, and canonical metadata. |
| `sensitive_paths` | Probe for exposed sensitive files and administrative endpoints. |
| `shodan` | Look up a host on Shodan for open ports, banners, and known vulnerabilities. |
| `sitemap` | Parse `sitemap.xml` (and nested sitemap indexes) for URLs and sensitive paths. |
| `source_maps` | Detect exposed JavaScript source maps referenced by the page or its scripts. |
| `spa_routes` | Extract client-side routes (React Router, Vue Router, Angular) from scripts. |
| `spring_actuator` | Probe Spring Boot Actuator endpoints (including legacy paths) for exposed env, heapdump, jolokia, configprops, gateway routes, and more. |
| `sri` | Find cross-origin scripts and stylesheets loaded without Subresource Integrity. |
| `ssdp` | Discover UPnP/SSDP devices on the local link, parse descriptions, and flag Internet Gateway devices. |
| `ssh` | Read an SSH server banner and KEXINIT algorithms; flag SSHv1 and legacy KEX, cipher, MAC, and host-key suites. |
| `subdomain_takeover` | Resolve the CNAME chain and flag dangling records pointing at claimable services. |
| `subdomains` | Enumerate subdomains from certificate transparency logs (`crt.sh`). |
| `swagger` | Locate and parse exposed Swagger/OpenAPI specifications (endpoints, servers, auth). |
| `tech_fingerprint` | Fingerprint the web server, framework, CMS, and client libraries. |
| `third_parties` | Map external domains loaded by the page (supply chain / data flow). |
| `tls` | Inspect the TLS certificate, protocol, and cipher of a host. |
| `tls_deep` | Enumerate TLS protocols accepted by a host and flag deprecated versions. |
| `vcs_dirs` | Probe for exposed Subversion, Mercurial, Bazaar, CVS, and Darcs metadata directories (use `dot_git` for Git). |
| `verbose_errors` | Detect verbose error pages, stack traces, and debug output. |
| `waf_cdn` | Detect WAF, CDN, and caching layers from headers, cookies, and server banners. |
| `wayback` | Harvest historical URLs from the Wayback Machine CDX API. |
| `websocket_endpoints` | Extract WebSocket (`ws://`, `wss://`) endpoints from the page and its scripts. |
| `well_known` | Probe `/.well-known/` URIs (`security.txt`, OIDC discovery, `assetlinks.json`) for metadata. |
| `wifi` | Inventory nearby Wi-Fi networks via the local adapter; flag open, WEP, legacy WPA, WPS, and duplicate SSIDs. |
| `wordpress` | Fingerprint WordPress and enumerate REST API, XML-RPC, readme, and author surfaces. |
| `zone_transfer` | Attempt an AXFR against the domain's nameservers to detect an open zone transfer. |

</details>

---

## How It Works

### Design conventions & guardrails

- **Optional secret redaction**: matched values are returned verbatim by default; add `REDACT=true` to `secrets`, `firebase`, `jwt`, or `dot_git` to mask credential-shaped values (e.g. `AKIA**************LE`), sensitive JWT claims/signatures (`sub`, `email`, etc.), or credentials embedded in remote URLs before sharing output.
- **Soft-404 calibration**: `sensitive_paths` first probes a random non-existent path so catch-all HTTP `200` responses do not flood results with false positives.
- **Non-destructive canaries**: `cors`, `open_redirect`, and `host_header` inject a harmless `recon-tool-canary.example` marker and report a finding only when the canary is reflected or honoured.
- **Non-judgmental Firebase reporting**: Firebase client API keys are public by design, so `firebase` surfaces the configuration and directs the owner to verify Realtime Database / Firestore / Storage security rules rather than claiming an automatic vulnerability.
- **Pivot-ready fingerprints**: `favicon` outputs Shodan-compatible `mmh3` hashes alongside MD5 and SHA256; `known_vulns` feeds `tech_fingerprint` versions into the NVD to surface matching CVEs.
- **Fail-loudly API key checks**: `shodan` and `censys` require explicit credentials (module option or environment variable) and return a clear error when missing instead of failing silently.

### Secrets & structured JSON output

`secrets` fetches the target page, follows same-origin `<script src="...">` references (configurable via `SCAN_SCRIPTS` and `MAX_SCRIPTS`), and matches curated signatures for AWS, Google, GitHub, GitLab, Slack, Stripe, Square, Datadog, SendGrid, Mailgun, Mailchimp, Twilio, JWTs, private key blocks, basic-auth URLs, and generic secret assignments. Matched values are returned verbatim unless `REDACT=true` is set.

```json
{
  "secrets_found": true,
  "summary": { "total": 1, "by_type": { "aws_access_key_id": 1 }, "by_category": { "cloud": 1 } },
  "findings": [
    {
      "type": "aws_access_key_id",
      "category": "cloud",
      "confidence": "high",
      "mitre": [
        { "id": "T1552.001", "name": "Unsecured Credentials: Credentials In Files", "tactic": "Credential Access" },
        { "id": "T1078.004", "name": "Valid Accounts: Cloud Accounts", "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access" }
      ],
      "value": "AKIAIOSFODNN7EXAMPLE",
      "occurrences": [{ "source": "https://example.com/app.js", "line": 12 }]
    }
  ]
}
```

### GitLab recon suite

Four modules focus on self-hosted GitLab instances and exposed repositories:

- **`gitlab`**: fingerprints the instance (headers, `gon.gitlab_url`, `/users/sign_in`) and flags version disclosure, open self-service sign-up, and public health endpoints.
- **`gitlab_api`**: probes `/api/v4/` (`/version`, `/metadata`, `/projects`, `/users`, `/groups`, `/user`) for unauthenticated disclosure and user enumeration.
- **`gitlab_ci`**: fetches exposed `.gitlab-ci.yml` files and summarises jobs, stages, `include:` targets, deploy jobs, and referenced `$VARIABLES`.
- **`dot_git`**: detects exposed `/.git/` directories, reports readable artefacts (`HEAD`, `config`, `index`, etc.), and lists remote URLs (set `REDACT=true` to mask embedded credentials).

### Platform modules

- **`datadog`**: detects RUM/Logs SDKs, Session Replay, intake endpoints, APM headers, and exposed client tokens (`pub...`).
- **`github`**: accepts an org, repo, or URL and audits public repositories, workflows, and security posture (`GITHUB_TOKEN` raises rate limits).
- **`wordpress`**: probes `/wp-json/`, `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/readme.html`, `/wp-login.php`, and `/?author=1` to report version, themes, plugins, users, and exposure findings.
- **`aws`** / **`azure`**: harvest S3 bucket / CloudFront and Azure Blob / App Service / tenant references from pages and scripts, then test buckets/containers for public listing.
- **`jenkins`**: fingerprints `X-Jenkins` / `X-Instance-Identity` headers and checks `/api/json`, `/login`, `/manage`, and `/script` for unauthenticated access.

### Discovery & client-side modules

- **`rdap`**: resolves domain or IP registration metadata via `rdap.org` and flags expired, expiring-soon, on-hold, or pending-delete domains.
- **`sitemap`**: follows `Sitemap:` directives in `robots.txt`, walks nested sitemap indexes (`MAX_SITEMAPS`, `MAX_URLS`), and flags administrative/API paths.
- **`security_txt`**: validates RFC 9116 `security.txt` (well-known first, root fallback) for missing `Contact`/`Expires`, malformed or expired dates, plain HTTP, and canonical host mismatches.
- **`crossdomain`**: checks legacy Flash `crossdomain.xml` and Silverlight `clientaccesspolicy.xml` for wildcard (`*`) grants and `secure="false"`.
- **`postmessage`**: audits `message` listeners without `event.origin` checks and `postMessage` calls using wildcard target origins.

### Run-everything aggregator (`all`)

`all` runs every non-aggregator module in alphabetical order, prints live per-module status, and writes a complete per-module JSON audit log to `out/{timestamp}_{target}.log` (`out/` is gitignored):

```bash
vexora -x "use all; set TARGET https://example.com; set SKIP shodan,censys; run"
# log written to out/20261210T213000Z_example.com.log
```

| Option | Default | Description |
| --- | --- | --- |
| `TARGET` | *(required)* | Target URL or host |
| `SKIP` | `""` | Comma-separated modules to exclude (e.g. `shodan,censys`) |
| `ONLY` | `""` | Comma-separated allowlist to run a focused subset (e.g. `secrets,wordpress`) |
| `OUTPUT_DIR` | `out` | Directory where verbose `.log` files are written |

---

## MITRE ATT&CK Mapping

Every module and finding signature maps to **MITRE ATT&CK** techniques resolved to ID, name, and tactic from a single table ([`lib/Vexora/mitre.rb`](lib/Vexora/mitre.rb)). Even when a module produces zero findings, `Vexora::Mitre.attach` stamps a module-level `mitre` array onto its output so reports stay consistent.

<details>
<summary><strong>Module &amp; signature mapping table (click to expand)</strong></summary>

| Module | Signature | Techniques |
| --- | --- | --- |
| `secrets` | `aws_access_key_id`, `aws_secret_access_key` | T1552.001, T1078.004 |
| `secrets` | `google_api_key` | T1528, T1078.004 |
| `secrets` | `google_oauth_client_id` | T1528, T1592.002 |
| `secrets` | `github_token`, `github_fine_grained_token`, `gitlab_token` | T1528, T1078 |
| `secrets` | `slack_token`, `stripe_key`, `square_access_token`, `datadog_app_key` | T1528, T1078 |
| `secrets` | `slack_webhook`, `sendgrid_api_key`, `mailgun_api_key`, `mailchimp_api_key`, `twilio_api_key`, `json_web_token` | T1528 |
| `secrets` | `datadog_client_token` | T1528, T1592.002 |
| `secrets` | `private_key_block` | T1552.004 |
| `secrets` | `basic_auth_url`, `generic_secret_assignment` | T1552.001 |
| `datadog` | `rum_sdk`, `logs_sdk`, `session_replay`, `intake_endpoints`, `apm_headers` | T1592.002 |
| `datadog` | `credentials` | T1528, T1592.002 |
| `security_headers`, `tech_fingerprint`, `verbose_errors`, `third_parties`, `comments`, `tls` | header / markup / banner findings | T1592.002 |
| `waf_cdn` | WAF / CDN / cache findings | T1592.002, T1596.004 |
| `cookies` | `insecure_cookie` | T1539 |
| `sri` | `missing_sri` | T1195.002 |
| `source_maps` | `exposed_source_map` | T1592.002, T1213 |
| `endpoints` | `endpoint` | T1596 |
| `firebase` | `firebase_config` | T1078.004, T1530 |
| `cloud_buckets` | bucket references | T1530 |
| `pii` | email / phone findings | T1589.002 |
| `sensitive_paths` | exposed file / endpoint | T1595.002, T1595.003, T1552.001 |
| `api_docs` | `swagger_spec`, `openapi_spec`, `api_docs`, `graphql`, `graphql_ui` | T1596, T1213 |
| `http_methods` | `options_allow`, `trace_enabled` | T1595.002 |
| `ii2bleed` | `iis2bleed_memory_disclosure`, `iis2bleed_machine_key_exposed`, `iis2bleed_connection_strings_exposed` | T1595.002, T1552.001 |
| `subdomains` | certificate transparency names | T1596.001 |
| `wayback` | historical URLs | T1593, T1596 |
| `dns_records` | DNS records / SPF / DMARC | T1590.002 |
| `favicon` | favicon fingerprint | T1596 |
| `cors`, `csp`, `cache_headers`, `mixed_content`, `forms`, `dom_sinks` | CORS / CSP / cache / mixed-content / form / DOM-sink findings | T1592.002 |
| `redirects` | `http_hop`, `external_redirect`, `long_redirect_chain` | T1592.002 |
| `websocket_endpoints`, `spa_routes`, `robots`, `well_known`, `api_versions` | endpoint / route / metadata discovery | T1596 |
| `jwt` | `json_web_token` | T1528, T1552.001 |
| `swagger`, `graphql_schema` | `swagger_spec`, `graphql_endpoint` | T1596, T1213 |
| `open_redirect`, `host_header`, `method_override`, `crawler`, `tls_deep` | active-probe findings | T1595.002 |
| `subdomain_takeover` | `dangling_cname` | T1584.001 |
| `zone_transfer` | `open_zone_transfer` | T1590.002 |
| `dnssec`, `mx_provider` | DNS / mail posture | T1590.002 |
| `cert_transparency` | certificate transparency names | T1596.003 |
| `passive_dns` | passive DNS hostnames | T1596.001 |
| `shodan`, `censys` | host intelligence | T1596, T1596.005, T1590.005 |
| `known_vulns` | `known_cve` | T1595.002 |
| `dot_git` | `git_directory_exposed`, `git_config_exposed`, `git_index_exposed` | T1552.001, T1213 |
| `gitlab` | `gitlab_detected`, `gitlab_version`, `gitlab_open_registration` | T1592.002, T1596 |
| `gitlab_api` | `gitlab_api_unauthenticated`, `gitlab_user_disclosure`, `gitlab_version_disclosure` | T1596, T1213 |
| `gitlab_ci` | `gitlab_ci_exposed` | T1552.001, T1213 |
| `crossdomain` | `flash_crossdomain_wildcard`, `silverlight_client_access_wildcard`, `crossdomain_insecure_transport` | T1595.002 |
| `security_txt` | `security_txt_*` findings | T1596 |
| `sitemap` | `interesting_sitemap_url` | T1596 |
| `rdap` | `domain_expired`, `domain_expiring_soon`, `domain_on_hold`, `domain_pending_delete` | T1596, T1596.002 |
| `postmessage` | `message_listener_without_origin_check`, `postmessage_wildcard_target` | T1592.002 |
| `wordpress` | `wordpress_detected`, `wordpress_version`, `wordpress_readme_exposed`, `wordpress_xmlrpc_enabled`, `wordpress_rest_user_enumeration`, `wordpress_author_enumeration` | T1592.002, T1596 |
| `github` | repository, workflow, and security-posture findings | T1593.003, T1596 |
| `aws` | `s3_bucket_public_listing` | T1530, T1596 |
| `azure` | `azure_blob_public_listing` | T1530, T1596 |
| `jenkins` | `jenkins_detected`, `jenkins_version_disclosed`, `jenkins_unauthenticated_api`, `jenkins_manage_exposed`, `jenkins_script_console_exposed` | T1592.002, T1596 |
| `wifi` | `open_wifi_network`, `wep_wifi_network`, `legacy_wpa_network`, `wps_enabled`, `suspicious_ssid_duplicate` | T1016, T1590 |
| `bluetooth` | `bluetooth_discoverable`, `bluetooth_open_for_pairing` | T1016, T1592.001 |
| `mdns` | `mdns_sensitive_service` | T1016, T1046 |
| `ssdp` | `upnp_device_exposed`, `upnp_internet_gateway` | T1046 |
| `ssh` | `ssh_protocol_v1`, `ssh_banner_disclosed`, `weak_kex_algorithms`, `weak_cipher_algorithms`, `weak_mac_algorithms`, `weak_host_key_algorithms` | T1046, T1592.002 |
| `mqtt` | `mqtt_anonymous_access` | T1046, T1592.002 |
| `docker` | `docker_api_unauthenticated` | T1046, T1592.002 |
| `vcs_dirs` | `vcs_metadata_exposed`, `vcs_metadata_protected` | T1595.003, T1552.001, T1213 |
| `backup_files` | `backup_archive`, `database_dump`, `database_file`, `backup_file` | T1595.003, T1552.001, T1213 |
| `spring_actuator` | `spring_actuator_detected`, `spring_actuator_env_exposed`, `spring_actuator_heapdump_exposed`, `spring_actuator_jolokia_exposed`, `spring_actuator_gateway_routes_exposed`, `spring_actuator_configprops_exposed` and related | T1592.002, T1213, T1552.001 |
| `k8s_dashboard` | `k8s_dashboard_detected`, `k8s_dashboard_unauthenticated`, `k8s_dashboard_api_accessible` | T1046, T1592.002 |
| `grafana` | `grafana_detected`, `grafana_version_disclosed`, `grafana_anonymous_access`, `grafana_datasources_exposed`, `grafana_users_exposed` | T1046, T1592.002, T1213 |
| `kibana` | `kibana_detected`, `kibana_version_disclosed`, `kibana_spaces_exposed`, `kibana_saved_objects_exposed` | T1046, T1592.002, T1213 |
| `keycloak_version` | `keycloak_detected`, `keycloak_version_disclosed`, `keycloak_affected_version` | T1592.002 |
| `prometheus` | `prometheus_detected`, `prometheus_version_disclosed`, `prometheus_config_exposed`, `prometheus_config_secrets_exposed`, `prometheus_targets_exposed`, `prometheus_rules_exposed` | T1046, T1592.002, T1213 |
| `questdb` | `questdb_detected`, `questdb_version_disclosed`, `questdb_console_exposed`, `questdb_http_api_unauthenticated` | T1046, T1592.002, T1213 |
| `exposed_services` | `service_port_open`, `admin_service_exposed`, `database_service_exposed`, `redis_unauthenticated`, `memcached_unauthenticated`, `elasticsearch_exposed`, `docker_api_unauthenticated` | T1046 |
| `all`, `report` | aggregate runs (union of every module mapping) | all techniques |

</details>

<details>
<summary><strong>Reverse index: Technique → Modules (click to expand)</strong></summary>

| Technique | Modules |
| --- | --- |
| `T1016` System Network Configuration Discovery | `bluetooth`, `mdns`, `wifi` |
| `T1046` Network Service Discovery | `docker`, `exposed_services`, `grafana`, `k8s_dashboard`, `kibana`, `mdns`, `mqtt`, `prometheus`, `questdb`, `ssh`, `ssdp` |
| `T1078` Valid Accounts | `secrets` |
| `T1078.004` Valid Accounts: Cloud Accounts | `firebase`, `secrets` |
| `T1195.002` Compromise Software Supply Chain | `sri` |
| `T1213` Data from Information Repositories | `api_docs`, `backup_files`, `dot_git`, `gitlab_ci`, `gitlab_api`, `grafana`, `graphql_schema`, `kibana`, `prometheus`, `questdb`, `source_maps`, `spring_actuator`, `swagger`, `vcs_dirs` |
| `T1528` Steal Application Access Token | `datadog`, `jwt`, `secrets` |
| `T1530` Data from Cloud Storage | `aws`, `azure`, `cloud_buckets`, `firebase` |
| `T1539` Steal Web Session Cookie | `cookies` |
| `T1552.001` Unsecured Credentials: Credentials In Files | `backup_files`, `dot_git`, `gitlab_ci`, `ii2bleed`, `jwt`, `secrets`, `sensitive_paths`, `spring_actuator`, `vcs_dirs` |
| `T1552.004` Unsecured Credentials: Private Keys | `secrets` |
| `T1584.001` Compromise Infrastructure: Domains | `subdomain_takeover` |
| `T1589.002` Gather Victim Identity Information: Email Addresses | `pii` |
| `T1590` Gather Victim Network Information | `wifi` |
| `T1590.002` Gather Victim Network Information: DNS | `dns_records`, `dnssec`, `mx_provider`, `zone_transfer` |
| `T1590.005` Gather Victim Network Information: IP Addresses | `censys`, `shodan` |
| `T1592.001` Gather Victim Host Information: Hardware | `bluetooth` |
| `T1592.002` Gather Victim Host Information: Software | `cache_headers`, `comments`, `cors`, `csp`, `datadog`, `docker`, `dom_sinks`, `forms`, `gitlab`, `grafana`, `jenkins`, `k8s_dashboard`, `keycloak_version`, `kibana`, `mixed_content`, `mqtt`, `postmessage`, `prometheus`, `questdb`, `redirects`, `secrets`, `security_headers`, `source_maps`, `spring_actuator`, `ssh`, `tech_fingerprint`, `third_parties`, `tls`, `verbose_errors`, `waf_cdn`, `wordpress` |
| `T1593` Search Open Websites/Domains | `wayback` |
| `T1593.003` Search Open Websites/Domains: Code Repositories | `github` |
| `T1595.002` Active Scanning: Vulnerability Scanning | `crawler`, `crossdomain`, `host_header`, `http_methods`, `ii2bleed`, `known_vulns`, `method_override`, `open_redirect`, `sensitive_paths`, `tls_deep` |
| `T1595.003` Active Scanning: Wordlist Scanning | `backup_files`, `sensitive_paths`, `vcs_dirs` |
| `T1596` Search Open Technical Databases | `api_docs`, `api_versions`, `aws`, `azure`, `censys`, `endpoints`, `favicon`, `github`, `gitlab`, `gitlab_api`, `graphql_schema`, `jenkins`, `rdap`, `robots`, `security_txt`, `shodan`, `sitemap`, `spa_routes`, `swagger`, `wayback`, `websocket_endpoints`, `well_known`, `wordpress` |
| `T1596.001` Search Open Technical Databases: DNS/Passive DNS | `passive_dns`, `subdomains` |
| `T1596.002` Search Open Technical Databases: WHOIS | `rdap` |
| `T1596.003` Search Open Technical Databases: Digital Certificates | `cert_transparency` |
| `T1596.004` Search Open Technical Databases: CDNs | `waf_cdn` |
| `T1596.005` Search Open Technical Databases: Scan Databases | `censys`, `shodan` |

</details>

---

## MCP (LLM Integration)

Vexora ships a dependency-free **Model Context Protocol (MCP)** stdio server (`vexora-mcp`) speaking JSON-RPC 2.0 across protocol versions `2024-11-05` to `2025-11-25`, letting AI agents invoke reconnaissance modules directly with structured schemas instead of composing fragile shell commands.

```bash
vexora-mcp                                     # installed via RubyGems
ruby /absolute/path/to/Vexora/exe/vexora-mcp   # from a local checkout
make mcp                                       # via Makefile
```

### Step 1 — Install Vexora

Install the gem so `vexora-mcp` is available on your `PATH`:

```bash
gem install Vexora
which vexora-mcp
```

Or use a local checkout (get its absolute path once):

```bash
realpath exe/vexora-mcp
# e.g. /Users/you/Vexora/exe/vexora-mcp
```

> **Tip for GUI apps (Claude Desktop, Cursor, Zed, Windsurf):** Desktop apps often launch with a minimal `PATH` that excludes rbenv/rvm/Homebrew Ruby shims. If a client reports `command not found`, replace `"vexora-mcp"` with the full path from `which vexora-mcp` (or use the full path from `which ruby` with `exe/vexora-mcp`).

### Step 2 — Connect your platform

#### Claude Code

Add Vexora with a single command (installed gem):

```bash
# Project scope (default)
claude mcp add vexora -- vexora-mcp

# User-wide across all projects
claude mcp add --scope user vexora -- vexora-mcp

# With optional API keys
claude mcp add --scope user \
  -e GITHUB_TOKEN=ghp_xxx \
  -e SHODAN_API_KEY=xxx \
  vexora -- vexora-mcp
```

From a local checkout:

```bash
claude mcp add vexora -- ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

Verify the registration:

```bash
claude mcp list
```

Or commit a project-level `.mcp.json` (template: [`lib/Vexora/mcp/clients/claude_code.json`](lib/Vexora/mcp/clients/claude_code.json)):

```json
{
  "mcpServers": {
    "vexora": {
      "command": "vexora-mcp",
      "env": {}
    }
  }
}
```

#### OpenCode (V2)

Add Vexora to `opencode.json` / `opencode.jsonc` in your project root or `~/.config/opencode/opencode.json` (template: [`lib/Vexora/mcp/clients/opencode.json`](lib/Vexora/mcp/clients/opencode.json)):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "vexora": {
        "type": "local",
        "command": ["vexora-mcp"],
        "protocol": "legacy",
        "timeout": {
          "execution": 600000
        },
        "environment": {
          "GITHUB_TOKEN": "",
          "SHODAN_API_KEY": ""
        }
      }
    }
  }
}
```

For a local checkout, set `"command": ["ruby", "/absolute/path/to/Vexora/exe/vexora-mcp"]`.
`"protocol": "legacy"` ensures the standard `initialize` handshake is used, and `timeout.execution` (10 min) gives aggregate `all` / `report` sweeps room to complete. Tools appear as `vexora_<tool>` (e.g. `vexora_secrets`).

#### Claude Desktop

Edit the Claude Desktop config file and restart the app:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "vexora": {
      "command": "vexora-mcp",
      "env": {
        "GITHUB_TOKEN": "",
        "SHODAN_API_KEY": ""
      }
    }
  }
}
```

#### Cursor

Add the `mcpServers` block above to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project), then reload Cursor (template: [`lib/Vexora/mcp/clients/cursor.json`](lib/Vexora/mcp/clients/cursor.json)).

#### VS Code / GitHub Copilot

Create or update `.vscode/mcp.json` in your workspace (template: [`lib/Vexora/mcp/clients/vscode.json`](lib/Vexora/mcp/clients/vscode.json)):

```json
{
  "servers": {
    "vexora": {
      "type": "stdio",
      "command": "vexora-mcp",
      "env": {}
    }
  }
}
```

#### Zed

Add a `context_servers` entry to `~/.config/zed/settings.json` (template: [`lib/Vexora/mcp/clients/zed.json`](lib/Vexora/mcp/clients/zed.json)):

```json
{
  "context_servers": {
    "vexora": {
      "command": {
        "path": "vexora-mcp",
        "args": [],
        "env": {}
      }
    }
  }
}
```

#### Trae, Windsurf, Cline & Roo Code

These clients all use the standard `mcpServers` JSON format shown under Claude Desktop:

| Platform | Config location | Template |
| --- | --- | --- |
| **Trae** | `~/.trae/mcp.json` or `.trae/mcp.json` | [`trae.json`](lib/Vexora/mcp/clients/trae.json) |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | [`windsurf.json`](lib/Vexora/mcp/clients/windsurf.json) |
| **Cline** | Cline panel → **MCP Servers** → **Configure MCP Servers** | [`claude_desktop.json`](lib/Vexora/mcp/clients/claude_desktop.json) |
| **Roo Code** | Roo Code panel → **MCP Servers** → **Edit Global / Project MCP** (`.roo/mcp.json`) | [`claude_desktop.json`](lib/Vexora/mcp/clients/claude_desktop.json) |

See [`lib/Vexora/mcp/README.md`](lib/Vexora/mcp/README.md) for local-checkout overrides and troubleshooting.

### Usage with an LLM

Once connected, describe the authorized target in natural language and let the model select the right tool:

| You say | The model calls |
| --- | --- |
| List available recon modules and their MITRE techniques | `list_modules` |
| Find modules related to exposed panels or MITRE `T1046` | `search_modules` (`query="panel"`, `mitre="T1046"`) |
| Fingerprint technologies and check security headers on `https://example.com` | `tech_fingerprint`, `security_headers` |
| Run headers, cookies and secrets checks in one shared-target batch | `run_modules` (`modules=[...]`, `options={"TARGET": ...}`) |
| Scan the page and scripts for leaked tokens on this staging target | `secrets` |
| Audit our self-hosted GitLab surface and exposed `.git` / CI files | `gitlab`, `gitlab_api`, `gitlab_ci`, `dot_git` |
| Run a focused multi-module sweep and save a verbose log | `all` (`ONLY="secrets,security_headers,wordpress"`) |

Verify the server locally without a client (exits cleanly when stdin closes):

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_modules","arguments":{}}}' \
  | vexora-mcp 2>/dev/null
```

### Exposed MCP surface

| Kind | Name / URI | Purpose |
| --- | --- | --- |
| **Tools (86)** | `<module>` (e.g. `secrets`, `wordpress`, `github`, `all`) | One typed tool per Vexora module (`vexora_<module>` aliases also accepted) |
| **Utility tools (6)** | `list_modules`, `search_modules`, `module_info`, `run_module`, `run_modules`, `console` | Catalogue discovery and keyword/MITRE search, option inspection, single/batched dispatch, and scripted console execution |
| **Resources (5)** | `vexora://modules`, `vexora://mitre`, `vexora://readme`, `vexora://version`, `vexora://changelog` | Read-only JSON module catalogue, complete MITRE ATT&CK map, README, version, and changelog |
| **Resource templates (2)** | `vexora://modules/{module}`, `vexora://mitre/{technique}` | Per-module options/MITRE summary and per-technique metadata with mapped modules |
| **Prompts (4)** | `authorized_recon`, `web_recon`, `exposed_panels_recon`, `local_radio_recon` | Guided workflows for authorization, web recon, exposed panels/services, and local radio inventory |

Conventions:

- **Clean stdio transport**: `stdout` carries JSON-RPC 2.0 frames only; module console output and `all` progress are captured internally so the protocol stream is never corrupted.
- **Structured results**: every tool returns JSON `content` plus `structuredContent`, with module-level and per-finding `mitre` mappings attached automatically.
- **Sensitive credentials**: pass `GITHUB_TOKEN`, `SHODAN_API_KEY`, `CENSYS_API_ID`, and `CENSYS_API_SECRET` through your MCP client's `env` block rather than tool arguments so secrets are not stored in chat transcripts.

---

## Extending Vexora

Every module is self-contained. Drop a file in `lib/Vexora/modules/` and inherit from `Vexora::Module` — the console, `all`/`report` aggregators, and MCP server pick it up automatically with zero manual registration:

```ruby
# frozen_string_literal: true

module Vexora
  module Modules
    class MyTool < Vexora::Module
      describe "mytool", "What this tool does."

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Request timeout in seconds", default: 10

      def run
        # Return a Hash (rendered as syntax-highlighted JSON) or raise Vexora::Error
        { target: self["TARGET"], findings: [] }
      end
    end
  end
end
```

---

## Development & Testing

```bash
make help         # list all Makefile targets
make check        # syntax-check all Ruby files (ruby -c)
make test         # syntax check + full Minitest suite (96 test files, verbose)
make lint         # check style with RuboCop
make format       # auto-correct style with RuboCop (-A)
make run          # launch interactive console from local checkout
make list         # print module list from local checkout
make mcp          # start stdio MCP server from local checkout
make build        # build pkg/Vexora-<version>.gem
make binaries     # build universal Linux/macOS/Windows .com binaries into dist/
make install      # build and install gem locally
make clean        # remove pkg/ and built .gem files
```

The test suite uses **Minitest** and drives scanners against an in-process local HTTP fake server ([`test/test_helper.rb`](test/test_helper.rb)), so tests run fast, deterministically, and never touch the external network. Run any test file directly:

```bash
ruby -Itest test/secrets_scanner_test.rb
ruby -Itest test/mcp_server_test.rb
```

### Directory layout

```text
Vexora/
├── exe/
│   ├── vexora                  # CLI entry point (interactive, -x, -r, --version)
│   └── vexora-mcp              # Standalone MCP stdio server entry point
├── lib/
│   ├── Vexora.rb               # Top-level loader & auto-registration
│   └── Vexora/
│       ├── framework/          # Console, Module DSL, PageModule base, Registry
│       ├── mcp/                # MCP JSON-RPC server, ToolRegistry, per-client JSON configs
│       ├── modules/            # 86 self-contained reconnaissance modules + scanners
│       ├── run_all/            # `all` runner & timestamped log writer
│       ├── http.rb             # Shared HTTP client & redirect handling
│       ├── probe.rb            # Active HTTP probe helpers
│       ├── dns_query.rb        # DNS resolution helpers
│       ├── page_scanner.rb     # Shared HTML/script fetcher & parser
│       ├── mitre.rb            # Complete MITRE ATT&CK technique reference & index
│       ├── theme.rb            # ANSI colour theme & TTY/NO_COLOR handling
│       └── version.rb          # Gem version constant
├── test/                       # 96 Minitest files + in-process FakeServer helper
├── bin/                        # Development helpers (setup, console)
├── script/
│   └── build-binaries.sh       # OCRAN + CosmoRuby universal binary builder
├── .github/workflows/
│   ├── ci.yml                  # Matrix tests, gem build, universal binary build
│   └── release.yml             # Tag-triggered gem + GitHub Release publishing
├── .gitlab-ci.yml              # GitLab test, build, package registry & release pipeline
├── Vexora.gemspec              # RubyGems package specification
├── Makefile                    # Common developer & release tasks
├── CHANGELOG.md                # Release history
└── LICENSE.txt                 # MIT License
```

---

## Publishing & Releases

### Cross-platform artifacts

Each release produces two complementary artifacts:

| Artifact | Platforms | Notes |
| --- | --- | --- |
| `Vexora-<version>.gem` | Any OS with Ruby >= 2.6 (Linux, macOS, Windows) | Pure-Ruby gem (`platform: ruby`); installs the `vexora` and `vexora-mcp` executables. |
| `vexora-<version>-universal.com` | Linux, macOS and Windows (x86-64 & ARM) | Single-file Cosmopolitan APE built with Ruby 4.0 via [OCRAN](https://github.com/Largo/ocran) + CosmoRuby; no Ruby installation required. |
| `vexora-mcp-<version>-universal.com` | Linux, macOS and Windows (x86-64 & ARM) | Same universal packaging for the MCP stdio server. |
| `SHA256SUMS` | — | Checksums for all release assets. |

Universal binaries are built locally or in CI with:

```bash
gem install ocran --no-document   # build host needs Ruby >= 3.3 and curl
make binaries                     # or: bash script/build-binaries.sh dist
```

`script/build-binaries.sh` caches CosmoRuby's `ruby.com` in `.cache/ruby.com` (override with `COSMO_RUBY=/path/to/ruby.com` or `COSMO_RUBY_URL=...`) and writes `dist/vexora-<version>-universal.com`, `dist/vexora-mcp-<version>-universal.com` and `dist/SHA256SUMS`. `dist/` and `.cache/` are git-ignored.

### GitHub Actions

- **`.github/workflows/ci.yml`** runs on pushes, pull requests and manual dispatch:
  - Tests Ruby **2.6–4.0** on `ubuntu-latest` plus Ruby 4.0 on `macos-15` and `windows-2025`.
  - Runs `make check`, `make mcp-test`, and builds/tests the RubyGem plus both universal binaries.
  - Uploads `gem` and `universal-binaries` workflow artifacts; RuboCop lints the full tree.
- **`.github/workflows/release.yml`** runs on tags `v*` (and manually for artifact builds only):
  - Verifies the tag matches `Vexora::VERSION` in `lib/Vexora/version.rb`, runs the test suite and builds all artifacts.
  - Pushes `Vexora-<version>.gem` to RubyGems when the `RUBYGEMS_API_KEY` repository secret is configured (skips with a notice otherwise).
  - Creates or updates the GitHub Release with the gem, both `.com` binaries and `SHA256SUMS`.

### GitLab CI

- **`.gitlab-ci.yml`** provides `test` (Ruby 4.0 + 3.3), `lint` (RuboCop 1.93.0), `build:gem`, `build:binaries`, and a tag-only `release:gem` job.
- `release:gem` validates that the tag matches `Vexora::VERSION`, pushes to RubyGems when the `RUBYGEMS_API_KEY` CI/CD variable is set, uploads the gem + universal binaries + `SHA256SUMS` to the GitLab Generic Package Registry, and creates a GitLab Release linking those assets.

### Cutting a release

1. Bump `Vexora::VERSION` in [`lib/Vexora/version.rb`](lib/Vexora/version.rb) and update [`CHANGELOG.md`](CHANGELOG.md).
2. Verify locally:

```bash
make test
make build
```

3. Commit, tag and push (GitHub Actions publishes the Release and, with the secret configured, RubyGems; GitLab CI publishes on its tag pipeline):

```bash
git tag -a v0.1.0 -m "Vexora 0.1.0"
git push origin main --tags
# or push manually:
make build
gem push pkg/Vexora-*.gem
```

---

<div align="center">

<h2>Support</h2>

<p>If you find this project useful, you are welcome to buy me a coffee</p>
<p><sub>Your support keeps this project maintained and improving</sub></p>

<br/>

<strong>WeChat donation QR code</strong><br/><br/>
<img src="https://raw.gitcode.com/ctkqiang_sr/ctkqiang_sr/raw/main/mm_reward_qrcode_1778988737577.png"
     alt="WeChat donation QR code"
     width="240"
     style="border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.15);" />

<br/>
<br/>

</div>

---

## Contributing

Bug reports and pull requests are welcome at [github.com/ctkqiang/Vexora](https://github.com/ctkqiang/Vexora). Contributors are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

MIT — see [LICENSE.txt](LICENSE.txt).
