# Vexora

Vexora is a modular reconnaissance console for authorized security testing.
It bundles 68 passive, active, network and platform-specific modules behind a
Metasploit-style console with ANSI colouring, JSON output and a run-all logger.

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'Vexora'
```

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install Vexora

## Usage

Vexora is a small Metasploit-style framework: tools are self-contained
modules, and you drive them from an interactive console.

```bash
ruby -Ilib exe/vexora
```

```
vexora ❯ show modules

  Modules (68)
  ──────────────────────────────────────────────────────────────────────────────
  all              Run every module and write a verbose log to out/{timestamp}_{target}.log.
  api_docs         Discover exposed API documentation (Swagger/OpenAPI) and GraphQL endpoints.
  api_versions     Probe common API version roots (/api/v1, /v2, /rest) for reachable APIs.
  aws              Find S3 bucket references and test them for public listing; inventory CloudFront.
  azure            Find Azure blob containers and App Service references; test blobs for public listing.
  cache_headers    Analyse Cache-Control / Vary / Age headers for cache poisoning and leakage risk.
  censys           Look up a host on Censys for exposed services and certificates.
  cert_transparency Query certificate transparency logs for issuers, validity windows and SANs.
  cloud_buckets    Find references to S3, GCS, Azure and Spaces buckets in the page and its scripts.
  comments         Surface interesting HTML/JavaScript comments (TODOs, internal hosts, secrets hints).
  cookies          Inspect Set-Cookie attributes for missing Secure/HttpOnly/SameSite flags.
  cors             Inspect CORS headers for wildcard, null and reflected-origin misconfigurations.
  crawler          Crawl a bounded number of same-origin pages and inventory the links found.
  crossdomain      Fetch crossdomain.xml / clientaccesspolicy.xml and flag wildcard cross-domain grants.
  csp              Parse the Content-Security-Policy and flag unsafe directives and gaps.
  datadog          Detect Datadog client-side SDKs, intake endpoints and exposed client tokens.
  dns_records      Collect DNS records (A, AAAA, MX, NS, TXT, CNAME) and the SPF/DMARC posture.
  dnssec           Check whether the domain publishes DNSSEC records (DNSKEY / DS).
  dom_sinks        Map dangerous JavaScript sinks (innerHTML, eval, document.write) as a DOM-XSS surface.
  dot_git          Detect an exposed /.git/ directory and report the artefacts that leak the repository.
  endpoints        Harvest API endpoints and internal paths from the page and its scripts.
  favicon          Fetch the favicon and compute hashes (Shodan-style mmh3, MD5, SHA256) for pivoting.
  firebase         Detect exposed Firebase configuration and flag it for rules verification.
  forms            Inventory HTML forms and flag missing CSRF tokens and insecure actions.
  github           Enumerate a GitHub organization or repository: public repos, workflows and security posture.
  gitlab           Fingerprint a self-hosted GitLab instance and enumerate its unauthenticated surface.
  gitlab_api       Probe the GitLab API v4 for endpoints that answer without authentication.
  gitlab_ci        Detect an exposed .gitlab-ci.yml and summarise the jobs, includes and variables it leaks.
  graphql_schema   Detect GraphQL endpoints and dump the schema when introspection is enabled.
  host_header      Send spoofed Host / forwarding headers and detect reflection (host header injection).
  http_methods     Enumerate allowed HTTP methods (OPTIONS/TRACE/HEAD) and flag dangerous ones.
  jenkins          Fingerprint Jenkins and probe the API, login, manage and script-console surfaces.
  jwt              Find JWTs in the page and its scripts, then decode the header and claims.
  known_vulns      Fingerprint the target, then look up known CVEs for the detected software versions.
  method_override  Detect servers that honour X-HTTP-Method-Override (method override abuse).
  mixed_content    Flag insecure http:// resources loaded from an https:// page.
  mx_provider      Resolve MX records and attribute the domain to a mail provider.
  open_redirect    Test common redirect parameters for open-redirect behaviour.
  passive_dns      Look up hostnames for a domain through a passive DNS source.
  pii              Harvest email addresses and phone numbers exposed in the page and its scripts.
  postmessage      Inventory postMessage calls and message listeners; flag wildcards and missing origin checks.
  rdap             Look up domain and IP registration data (registrar, dates, statuses, nameservers).
  redirects        Follow the redirect chain and flag HTTP hops, external redirects and long chains.
  report           Run every other module against a target and aggregate the results.
  robots           Parse robots.txt and sitemap.xml for hidden paths and endpoint hints.
  secrets          Scan a target page and its same-origin scripts for exposed secrets and credentials.
  security_headers Check for missing or weak HTTP security headers.
  security_txt     Parse security.txt for contacts, expiry, policy and canonical metadata.
  sensitive_paths  Probe for exposed sensitive files and administrative endpoints.
  shodan           Look up a host on Shodan for open ports, banners and known vulnerabilities.
  sitemap          Parse sitemap.xml (and nested sitemap indexes) for URLs and sensitive paths.
  source_maps      Detect exposed JavaScript source maps referenced by the page or its scripts.
  spa_routes       Extract client-side routes (React Router, Vue Router, Angular) from scripts.
  sri              Find cross-origin scripts and stylesheets loaded without Subresource Integrity.
  subdomain_takeover Resolve the CNAME chain and flag dangling records pointing at claimable services.
  subdomains       Enumerate subdomains from certificate transparency logs (crt.sh).
  swagger          Locate and parse exposed Swagger/OpenAPI specifications (endpoints, servers, auth).
  tech_fingerprint Fingerprint the web server, framework, CMS and client libraries.
  third_parties    Map external domains loaded by the page (supply chain / data flow).
  tls              Inspect the TLS certificate, protocol and cipher of a host.
  tls_deep         Enumerate the TLS protocols a host accepts and flag deprecated versions.
  verbose_errors   Detect verbose error pages, stack traces and debug output.
  waf_cdn          Detect WAF, CDN and caching layers from headers, cookies and server banners.
  wayback          Harvest historical URLs from the Wayback Machine CDX API.
  websocket_endpoints Extract WebSocket (ws://, wss://) endpoints from the page and its scripts.
  well_known       Probe /.well-known/ URIs (security.txt, OIDC discovery, assetlinks) for metadata.
  wordpress        Fingerprint WordPress and enumerate REST API, XML-RPC, readme and author surfaces.
  zone_transfer    Attempt an AXFR against the domain's nameservers to detect an open zone transfer.

vexora ❯ use datadog
✔ Using datadog

vexora (datadog) ❯ show options

  Module options (datadog)
  ──────────────────────────────────────────────────────────────────────────────────────
  Name              Current Setting       Required  Description
  TARGET            (unset)               yes       Target URL to scan
  MAX_REDIRECTS     5                     no        Maximum number of redirects to follow

vexora (datadog) ❯ set TARGET https://example.com
TARGET => https://example.com
vexora (datadog) ❯ run
```

The console uses ANSI colour on a TTY and falls back to plain text when the
output is piped or `NO_COLOR` is set.

### Module catalogue

Modules are grouped by how invasive they are. Every module takes `TARGET`; the
rest are optional.

| Group | Modules | What they do |
| --- | --- | --- |
| Passive (page + same-origin scripts) | `secrets`, `security_headers`, `cookies`, `tech_fingerprint`, `sri`, `source_maps`, `endpoints`, `firebase`, `cloud_buckets`, `third_parties`, `pii`, `comments`, `verbose_errors`, `mixed_content`, `websocket_endpoints`, `spa_routes`, `forms`, `dom_sinks`, `jwt`, `postmessage` | Fetch the target page (and its same-origin scripts) and analyse the response, markup and JavaScript. |
| Response headers | `waf_cdn`, `cors`, `csp`, `cache_headers`, `redirects` | Detect WAF/CDN/cache layers and flag weak CORS, CSP, caching and redirect policies from headers. |
| Active probing | `sensitive_paths`, `api_docs`, `http_methods`, `robots`, `well_known`, `api_versions`, `swagger`, `graphql_schema`, `open_redirect`, `host_header`, `method_override`, `crawler`, `dot_git`, `gitlab`, `gitlab_api`, `gitlab_ci`, `crossdomain`, `security_txt`, `sitemap` | Send a small, bounded set of requests to enumerate sensitive files, API docs, metadata documents and to test redirect/host-header/method-override behaviour. |
| Network / TLS / DNS | `tls`, `tls_deep`, `dns_records`, `dnssec`, `mx_provider`, `zone_transfer`, `subdomain_takeover` | Connect to the host, enumerate TLS protocols, resolve DNS records, check DNSSEC and mail posture, and test for open zone transfers and dangling CNAMEs. |
| External enrichment | `subdomains`, `cert_transparency`, `wayback`, `favicon`, `passive_dns`, `shodan`, `censys`, `known_vulns`, `rdap` | Query public data sources (crt.sh, the Wayback Machine, passive DNS, Shodan, Censys, RDAP, the NVD) or compute fingerprints for pivoting. |
| Platform | `github`, `wordpress`, `aws`, `azure`, `jenkins` | Fingerprint a platform and enumerate its unauthenticated surface: GitHub org/repo metadata, WordPress endpoints, public S3 buckets, Azure blob containers and Jenkins consoles. |
| Aggregator | `report`, `all` | Run every other module and aggregate the results. `all` additionally writes a verbose per-module log to `out/{timestamp}_{target}.log`. |

A few conventions apply throughout:

- **Secrets are redacted.** Values that look like credentials are masked before
  they reach the output (e.g. `AKIA**************LE`). The `jwt` module decodes a
  token's header and claims but never stores the signature, and redacts
  sensitive claims (`sub`, `email`, …).
- **Firebase keys are reported, not judged.** Firebase API keys are public by
  design, so the finding points the owner at their Realtime Database / Storage
  rules instead of asserting a vulnerability.
- **Soft-404 aware.** `sensitive_paths` first probes a random path so a
  catch-all 200 response does not turn every path into a false positive.
- **Fingerprints are pivot-ready.** `favicon` returns the Shodan-compatible
  `mmh3` hash alongside MD5/SHA256, and `known_vulns` feeds `tech_fingerprint`
  versions into the NVD to surface CVEs.
- **Active checks use a canary.** `cors`, `open_redirect` and `host_header` send a
  `recon-tool-canary.example` value and only report a finding when it is
  reflected — nothing destructive is sent.
- **API-key modules fail loudly, not silently.** `shodan` and `censys` require a
  key (option or `SHODAN_API_KEY` / `CENSYS_API_ID` + `CENSYS_API_SECRET`) and
  return an explicit error when it is missing.
- **Run everything with a paper trail.** `all` runs every non-aggregator module,
  prints progress, and writes a verbose per-module JSON log to
  `out/{timestamp}_{target}.log` (`OUTPUT_DIR` overrides the directory). `out/`
  is gitignored. Use `SKIP` / `ONLY` to scope the run.
- **Colour-aware console.** The prompt, tables and JSON output use ANSI colour
  on a TTY and fall back to plain text when piped or when `NO_COLOR` is set.

### GitLab recon

Four modules cover a self-hosted GitLab estate and the repositories it serves:

- **`gitlab`** fingerprints the instance (GitLab headers, `gon.gitlab_url`,
  `/users/sign_in`) and reports version disclosure, open self-service sign-up and
  a publicly reachable health endpoint. The version it finds can be fed to
  `known_vulns`.
- **`gitlab_api`** probes `/api/v4/` for endpoints that answer without a token
  (`/version`, `/metadata`, `/projects`, `/users`, `/groups`, `/user`) and reports
  public projects and user enumeration.
- **`gitlab_ci`** fetches an exposed `.gitlab-ci.yml` and summarises the jobs,
  stages, `include:` targets, deploy jobs and referenced `$VARIABLES`.
- **`dot_git`** detects an exposed `/.git/` directory (a full source-code leak),
  reports which artefacts are readable, and lists remote URLs with any embedded
  credentials redacted.

```bash
ruby -Ilib exe/vexora -x "use gitlab; set TARGET https://gitlab.example.com; run"
```

Credential ownership still matters: a `glpat-` token surfaced by `secrets` only
becomes actionable once it can be tied to a person, which is an analysis step
rather than something a recon module can settle.

### Platform modules

- **`github`** accepts an organization, repository or GitHub URL. It queries the
  public API for repositories, workflows and security posture; `TOKEN` (or
  `GITHUB_TOKEN`) raises the rate limit.
- **`wordpress`** fingerprints the CMS and probes `/wp-json/`,
  `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/readme.html`, `/wp-login.php` and
  `/?author=1`. It reports the version, themes, plugins, users and exposure
  findings.
- **`aws`** collects S3 bucket references from the page and its scripts, probes
  each bucket for public listing (including region redirects) and inventories
  CloudFront domains.
- **`azure`** collects Azure blob container, App Service and tenant references
  from the page, then probes blob containers for public listing.
- **`jenkins`** fingerprints Jenkins from `X-Jenkins` / `X-Instance-Identity`
  headers and probes `/api/json`, `/login`, `/manage` and `/script` for
  unauthenticated API, management and script-console access.

```bash
ruby -Ilib exe/vexora -x "use wordpress; set TARGET https://example.com; run"
```

### Secrets module

`secrets` fetches the target page, follows same-origin `<script src="...">`
references, and matches a curated set of secret signatures (AWS, Google,
GitHub, GitLab, Slack, Stripe, Datadog, JWTs, private key blocks, embedded URL
credentials and generic hardcoded assignments). Matched values are **redacted**
in the output.

```bash
ruby -Ilib exe/vexora -x "use secrets; set TARGET https://example.com; run"
```

Each finding reports its `type`, `category`, `confidence`, the `mitre`
techniques it maps to, the redacted `value`, and the source URL/line where it
was seen:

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
      "value": "AKIA**************LE",
      "occurrences": [{ "source": "https://example.com/app.js", "line": 12 }]
    }
  ]
}
```

Set `SCAN_SCRIPTS false` to scan only the target page, and `MAX_SCRIPTS` to cap
how many same-origin scripts are fetched.

### Discovery and client-side modules

Five modules extend the catalogue with registration data, crawler metadata and
client-side messaging checks:

- **`rdap`** resolves a domain or IP through `rdap.org` and reports the
  registrar, lifecycle events, statuses and nameservers. Expired, expiring and
  on-hold domains are flagged.
- **`sitemap`** follows `Sitemap:` declarations in `robots.txt`, walks sitemap
  indexes (bounded by `MAX_SITEMAPS`) and collects URLs (bounded by `MAX_URLS`).
  Administrative and API-looking paths are reported as findings.
- **`security_txt`** parses RFC 9116 `security.txt` (well-known path first,
  legacy root fallback). It flags missing `Contact`/`Expires`, expired or
  malformed expiry values, plain-HTTP retrieval and canonical-host mismatches.
- **`crossdomain`** fetches the legacy Flash `crossdomain.xml` and Silverlight
  `clientaccesspolicy.xml` policies and flags wildcard (`*`) grants and
  `secure="false"` policies.
- **`postmessage`** inventories `message` event listeners and `postMessage`
  calls in the page and its same-origin scripts. Listeners without an
  `event.origin` check and calls using a wildcard target origin are reported.

```bash
ruby -Ilib exe/vexora -x "use rdap; set TARGET example.com; run"
```

### MITRE ATT&CK mapping

Every signature maps to one or more ATT&CK techniques, resolved to a name and
tactic in the output. Every module also carries a module-level `mitre` field,
even when it has no findings; `Vexora::Mitre::MODULE_TECHNIQUES` is the
complete source of truth. All modules share a single reference table
(`lib/Vexora/mitre.rb`):

| Module | Signature | Techniques |
| --- | --- | --- |
| secrets | `aws_access_key_id`, `aws_secret_access_key` | T1552.001, T1078.004 |
| secrets | `google_api_key` | T1528, T1078.004 |
| secrets | `google_oauth_client_id` | T1528, T1592.002 |
| secrets | `github_token`, `github_fine_grained_token`, `gitlab_token` | T1528, T1078 |
| secrets | `slack_token`, `stripe_key`, `square_access_token`, `datadog_app_key` | T1528, T1078 |
| secrets | `slack_webhook`, `sendgrid_api_key`, `mailgun_api_key`, `mailchimp_api_key`, `twilio_api_key`, `json_web_token` | T1528 |
| secrets | `datadog_client_token` | T1528, T1592.002 |
| secrets | `private_key_block` | T1552.004 |
| secrets | `basic_auth_url`, `generic_secret_assignment` | T1552.001 |
| datadog | `rum_sdk`, `logs_sdk`, `session_replay`, `intake_endpoints`, `apm_headers` | T1592.002 |
| datadog | `credentials` | T1528, T1592.002 |
| security_headers, tech_fingerprint, verbose_errors, third_parties, comments, tls | header / markup / banner findings | T1592.002 |
| waf_cdn | WAF / CDN / cache findings | T1592.002, T1596.004 |
| cookies | `insecure_cookie` | T1539 |
| sri | `missing_sri` | T1195.002 |
| source_maps | `exposed_source_map` | T1592.002, T1213 |
| endpoints | `endpoint` | T1596 |
| firebase | `firebase_config` | T1078.004, T1530 |
| cloud_buckets | bucket references | T1530 |
| pii | email / phone findings | T1589.002 |
| sensitive_paths | exposed file / endpoint | T1595.002, T1595.003, T1552.001 |
| api_docs | `swagger_spec`, `openapi_spec`, `api_docs`, `graphql`, `graphql_ui` | T1596, T1213 |
| http_methods | `options_allow`, `trace_enabled` | T1595.002 |
| subdomains | certificate transparency names | T1596.001 |
| wayback | historical URLs | T1593, T1596 |
| dns_records | DNS records / SPF / DMARC | T1590.002 |
| favicon | favicon fingerprint | T1596 |
| cors, csp, cache_headers, mixed_content, forms, dom_sinks | CORS / CSP / cache / mixed-content / form / DOM-sink findings | T1592.002 |
| redirects | `http_hop`, `external_redirect`, `long_redirect_chain` | T1592.002 |
| websocket_endpoints, spa_routes, robots, well_known, api_versions | endpoint / route / metadata discovery | T1596 |
| jwt | `json_web_token` | T1528, T1552.001 |
| swagger, graphql_schema | `swagger_spec`, `graphql_endpoint` | T1596, T1213 |
| open_redirect, host_header, method_override, crawler, tls_deep | active-probe findings | T1595.002 |
| subdomain_takeover | `dangling_cname` | T1584.001 |
| zone_transfer | `open_zone_transfer` | T1590.002 |
| dnssec, mx_provider | DNS / mail posture | T1590.002 |
| cert_transparency | certificate transparency names | T1596.003 |
| passive_dns | passive DNS hostnames | T1596.001 |
| shodan, censys | host intelligence | T1596, T1596.005, T1590.005 |
| known_vulns | `known_cve` | T1595.002 |
| dot_git | `git_directory_exposed`, `git_config_exposed`, `git_index_exposed` | T1552.001, T1213 |
| gitlab | `gitlab_detected`, `gitlab_version`, `gitlab_open_registration` | T1592.002, T1596 |
| gitlab_api | `gitlab_api_unauthenticated`, `gitlab_user_disclosure`, `gitlab_version_disclosure` | T1596, T1213 |
| gitlab_ci | `gitlab_ci_exposed` | T1552.001, T1213 |
| crossdomain | `flash_crossdomain_wildcard`, `silverlight_client_access_wildcard`, `crossdomain_insecure_transport` | T1595.002 |
| security_txt | `security_txt_*` findings | T1596 |
| sitemap | `interesting_sitemap_url` | T1596 |
| rdap | `domain_expired`, `domain_expiring_soon`, `domain_on_hold`, `domain_pending_delete` | T1596, T1596.002 |
| postmessage | `message_listener_without_origin_check`, `postmessage_wildcard_target` | T1592.002 |
| wordpress | `wordpress_detected`, `wordpress_version`, `wordpress_readme_exposed`, `wordpress_xmlrpc_enabled`, `wordpress_rest_user_enumeration`, `wordpress_author_enumeration` | T1592.002, T1596 |
| github | repository, workflow and security-posture findings | T1593.003, T1596 |
| aws | `s3_bucket_public_listing` | T1530, T1596 |
| azure | `azure_blob_public_listing` | T1530, T1596 |
| jenkins | `jenkins_detected`, `jenkins_version_disclosed`, `jenkins_unauthenticated_api`, `jenkins_manage_exposed`, `jenkins_script_console_exposed` | T1592.002, T1596 |
| all, report | aggregate runs (union of every module mapping) | all techniques |

#### Technique → module index

This is the complete reverse index used to build each module's `mitre` field:

| Technique | Modules |
| --- | --- |
| T1078 Valid Accounts | secrets |
| T1078.004 Valid Accounts: Cloud Accounts | firebase, secrets |
| T1195.002 Compromise Software Supply Chain | sri |
| T1213 Data from Information Repositories | api_docs, dot_git, gitlab_api, gitlab_ci, graphql_schema, source_maps, swagger |
| T1528 Steal Application Access Token | datadog, jwt, secrets |
| T1530 Data from Cloud Storage | aws, azure, cloud_buckets, firebase |
| T1539 Steal Web Session Cookie | cookies |
| T1552.001 Unsecured Credentials: Credentials In Files | dot_git, gitlab_ci, jwt, secrets, sensitive_paths |
| T1552.004 Unsecured Credentials: Private Keys | secrets |
| T1584.001 Compromise Infrastructure: Domains | subdomain_takeover |
| T1589.002 Gather Victim Identity Information: Email Addresses | pii |
| T1590.002 Gather Victim Network Information: DNS | dns_records, dnssec, mx_provider, zone_transfer |
| T1590.005 Gather Victim Network Information: IP Addresses | censys, shodan |
| T1592.002 Gather Victim Host Information: Software | cache_headers, comments, cors, csp, datadog, dom_sinks, forms, gitlab, jenkins, mixed_content, postmessage, redirects, secrets, security_headers, source_maps, tech_fingerprint, third_parties, tls, verbose_errors, waf_cdn, wordpress |
| T1593 Search Open Websites/Domains | wayback |
| T1593.003 Search Open Websites/Domains: Code Repositories | github |
| T1595.002 Active Scanning: Vulnerability Scanning | crawler, crossdomain, host_header, http_methods, known_vulns, method_override, open_redirect, sensitive_paths, tls_deep |
| T1595.003 Active Scanning: Wordlist Scanning | sensitive_paths |
| T1596 Search Open Technical Databases | api_docs, api_versions, aws, azure, censys, endpoints, favicon, github, gitlab, gitlab_api, graphql_schema, jenkins, rdap, robots, security_txt, shodan, sitemap, spa_routes, swagger, wayback, websocket_endpoints, well_known, wordpress |
| T1596.001 Search Open Technical Databases: DNS/Passive DNS | passive_dns, subdomains |
| T1596.002 Search Open Technical Databases: WHOIS | rdap |
| T1596.003 Search Open Technical Databases: Digital Certificates | cert_transparency |
| T1596.004 Search Open Technical Databases: CDNs | waf_cdn |
| T1596.005 Search Open Technical Databases: Scan Databases | censys, shodan |

Datadog findings are grouped by signature category, each carrying its `matches`
and `mitre`:

```json
{
  "datadog_detected": true,
  "findings": {
    "credentials": {
      "matches": ["pub1234..."],
      "mitre": [{ "id": "T1528", "name": "Steal Application Access Token", "tactic": "Credential Access" }]
    }
  }
}
```

### Run everything

`all` runs every non-aggregator module, prints progress and writes a verbose
per-module JSON log:

```bash
ruby -Ilib exe/vexora -x "use all; set TARGET https://example.com; run"
# log written to out/20261210T213000Z_example.com.log
```

Use `set SKIP shodan,censys` to skip modules that need API keys, `set ONLY
secrets,wordpress` to run a subset, and `set OUTPUT_DIR /tmp/vexora` to change
the log directory.

### Console commands

| Command | Description |
| --- | --- |
| `show modules` | List available tool modules |
| `use <module>` | Select a module |
| `show options` | Show the selected module's options |
| `set <OPTION> <value>` | Set an option |
| `unset <OPTION>` | Clear an option |
| `run` / `exploit` | Run the selected module |
| `back` | Deselect the current module |
| `help` | Show help |
| `exit` / `quit` | Leave the console |

### MCP server

Vexora ships a dependency-free MCP stdio server that exposes every module as a
tool. It works with Claude Code, Claude Desktop, Cursor, Trae, OpenCode, VS
Code/Copilot, Windsurf, Cline, Roo Code and Zed.

```bash
ruby /absolute/path/to/Vexora/exe/vexora-mcp
# or
make mcp
```

Tools include one entry per module (for example `secrets`, `wordpress`,
`github`, `all`) plus `list_modules`, `module_info`, `run_module` and `console`.
Resources expose the module catalogue and the complete MITRE ATT&CK mapping.
Only use the server against targets you are authorized to assess.

See [`lib/Vexora/mcp/README.md`](lib/Vexora/mcp/README.md) for per-client
configuration and the ready-to-copy files in
[`lib/Vexora/mcp/clients/`](lib/Vexora/mcp/clients/).

### Non-interactive

```bash
# Run commands separated by ';'
ruby -Ilib exe/vexora -x "use datadog; set TARGET https://example.com; run"

# Run every module and write a verbose log
ruby -Ilib exe/vexora -x "use all; set TARGET https://example.com; run"

# Run commands from a file
ruby -Ilib exe/vexora -r recon.rc
```

### Adding a new tool

Drop a file in `lib/Vexora/modules/`. The module declares its own
environment (options) and implements `run`:

```ruby
module Vexora
  module Modules
    class MyTool < Vexora::Module
      describe "mytool", "What this tool does"

      option "TARGET", description: "URL to scan", required: true

      def run
        # return a Hash (rendered as JSON) or raise Vexora::Error
      end
    end
  end
end
```

It is picked up automatically by the console — no registration step needed.

## Testing

The suite uses **Minitest**, which ships with Ruby — no extra gems required
(useful here, since the gemspec still carries `TODO:` metadata that breaks
Bundler).

```bash
make test     # syntax check + the full Minitest suite (verbose)
make check    # syntax check only
make lint     # RuboCop
```

Tests live in `test/` and drive the scanners against a local, in-process HTTP
server (`test/test_helper.rb`), so they never touch the network. Each file can
also be run on its own:

```bash
ruby -Itest test/secrets_scanner_test.rb
```

## Development

After checking out the repo, run `bin/setup` to install dependencies. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/[USERNAME]/Vexora. This project is intended to be a safe, welcoming space for collaboration, and contributors are expected to adhere to the [Contributor Covenant](http://contributor-covenant.org) code of conduct.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).

## Code of Conduct

Everyone interacting in the Vexora project’s codebases, issue trackers, chat rooms and mailing lists is expected to follow the [code of conduct](https://github.com/[USERNAME]/Vexora/blob/master/CODE_OF_CONDUCT.md).
