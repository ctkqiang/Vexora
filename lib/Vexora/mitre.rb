# frozen_string_literal: true

module Vexora
  # MITRE ATT&CK techniques referenced by the scanner modules, resolved into
  # names and tactics when findings are returned. `MODULE_TECHNIQUES` is the
  # complete module-level index; `attach` stamps it onto every module result.
  module Mitre
    TECHNIQUES = {
      "T1016" => {
        name: "System Network Configuration Discovery",
        tactic: "Discovery"
      },
      "T1046" => {
        name: "Network Service Discovery",
        tactic: "Discovery"
      },
      "T1589" => {
        name: "Gather Victim Identity Information",
        tactic: "Reconnaissance"
      },
      "T1589.002" => {
        name: "Gather Victim Identity Information: Email Addresses",
        tactic: "Reconnaissance"
      },
      "T1590" => {
        name: "Gather Victim Network Information",
        tactic: "Reconnaissance"
      },
      "T1590.002" => {
        name: "Gather Victim Network Information: DNS",
        tactic: "Reconnaissance"
      },
      "T1590.005" => {
        name: "Gather Victim Network Information: IP Addresses",
        tactic: "Reconnaissance"
      },
      "T1592" => {
        name: "Gather Victim Host Information",
        tactic: "Reconnaissance"
      },
      "T1592.001" => {
        name: "Gather Victim Host Information: Hardware",
        tactic: "Reconnaissance"
      },
      "T1592.002" => {
        name: "Gather Victim Host Information: Software",
        tactic: "Reconnaissance"
      },
      "T1593" => {
        name: "Search Open Websites/Domains",
        tactic: "Reconnaissance"
      },
      "T1593.003" => {
        name: "Search Open Websites/Domains: Code Repositories",
        tactic: "Reconnaissance"
      },
      "T1595" => {
        name: "Active Scanning",
        tactic: "Reconnaissance"
      },
      "T1595.002" => {
        name: "Active Scanning: Vulnerability Scanning",
        tactic: "Reconnaissance"
      },
      "T1595.003" => {
        name: "Active Scanning: Wordlist Scanning",
        tactic: "Reconnaissance"
      },
      "T1596" => {
        name: "Search Open Technical Databases",
        tactic: "Reconnaissance"
      },
      "T1596.001" => {
        name: "Search Open Technical Databases: DNS/Passive DNS",
        tactic: "Reconnaissance"
      },
      "T1596.002" => {
        name: "Search Open Technical Databases: WHOIS",
        tactic: "Reconnaissance"
      },
      "T1596.003" => {
        name: "Search Open Technical Databases: Digital Certificates",
        tactic: "Reconnaissance"
      },
      "T1596.004" => {
        name: "Search Open Technical Databases: CDNs",
        tactic: "Reconnaissance"
      },
      "T1596.005" => {
        name: "Search Open Technical Databases: Scan Databases",
        tactic: "Reconnaissance"
      },
      "T1528" => {
        name: "Steal Application Access Token",
        tactic: "Credential Access"
      },
      "T1539" => {
        name: "Steal Web Session Cookie",
        tactic: "Credential Access"
      },
      "T1552.001" => {
        name: "Unsecured Credentials: Credentials In Files",
        tactic: "Credential Access"
      },
      "T1552.004" => {
        name: "Unsecured Credentials: Private Keys",
        tactic: "Credential Access"
      },
      "T1078" => {
        name: "Valid Accounts",
        tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access"
      },
      "T1078.004" => {
        name: "Valid Accounts: Cloud Accounts",
        tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access"
      },
      "T1195.002" => {
        name: "Compromise Software Supply Chain",
        tactic: "Initial Access"
      },
      "T1530" => {
        name: "Data from Cloud Storage",
        tactic: "Collection"
      },
      "T1213" => {
        name: "Data from Information Repositories",
        tactic: "Collection"
      },
      "T1584.001" => {
        name: "Compromise Infrastructure: Domains",
        tactic: "Resource Development"
      }
    }.freeze

    # Complete module -> technique index. Aggregators resolve to the union of
    # every module mapping (see `for_module`).
    MODULE_TECHNIQUES = {
      "api_docs" => %w[T1596 T1213],
      "api_versions" => %w[T1596],
      "aws" => %w[T1530 T1596],
      "azure" => %w[T1530 T1596],
      "backup_files" => %w[T1595.003 T1552.001 T1213],
      "bluetooth" => %w[T1016 T1592.001],
      "cache_headers" => %w[T1592.002],
      "censys" => %w[T1596 T1596.005 T1590.005],
      "cert_transparency" => %w[T1596.003],
      "cloud_buckets" => %w[T1530],
      "comments" => %w[T1592.002],
      "cookies" => %w[T1539],
      "cors" => %w[T1592.002],
      "crawler" => %w[T1595.002],
      "crossdomain" => %w[T1595.002],
      "csp" => %w[T1592.002],
      "datadog" => %w[T1528 T1592.002],
      "dns_records" => %w[T1590.002],
      "dnssec" => %w[T1590.002],
      "docker" => %w[T1046 T1592.002],
      "dom_sinks" => %w[T1592.002],
      "dot_git" => %w[T1552.001 T1213],
      "endpoints" => %w[T1596],
      "exposed_services" => %w[T1046],
      "favicon" => %w[T1596],
      "firebase" => %w[T1078.004 T1530],
      "forms" => %w[T1592.002],
      "github" => %w[T1593.003 T1596],
      "gitlab" => %w[T1592.002 T1596],
      "gitlab_api" => %w[T1596 T1213],
      "gitlab_ci" => %w[T1552.001 T1213],
      "grafana" => %w[T1046 T1592.002 T1213],
      "graphql_schema" => %w[T1596 T1213],
      "host_header" => %w[T1595.002],
      "http_methods" => %w[T1595.002],
      "ii2bleed" => %w[T1595.002 T1552.001],
      "jenkins" => %w[T1592.002 T1596],
      "jwt" => %w[T1528 T1552.001],
      "k8s_dashboard" => %w[T1046 T1592.002],
      "keycloak_version" => %w[T1592.002],
      "kibana" => %w[T1046 T1592.002 T1213],
      "known_vulns" => %w[T1595.002],
      "mdns" => %w[T1016 T1046],
      "method_override" => %w[T1595.002],
      "mixed_content" => %w[T1592.002],
      "mqtt" => %w[T1046 T1592.002],
      "mx_provider" => %w[T1590.002],
      "open_redirect" => %w[T1595.002],
      "passive_dns" => %w[T1596.001],
      "pii" => %w[T1589.002],
      "postmessage" => %w[T1592.002],
      "prometheus" => %w[T1046 T1592.002 T1213],
      "questdb" => %w[T1046 T1592.002 T1213],
      "rdap" => %w[T1596 T1596.002],
      "redirects" => %w[T1592.002],
      "robots" => %w[T1596],
      "secrets" => %w[T1528 T1078 T1078.004 T1552.001 T1552.004 T1592.002],
      "security_headers" => %w[T1592.002],
      "security_txt" => %w[T1596],
      "sensitive_paths" => %w[T1595.002 T1595.003 T1552.001],
      "shodan" => %w[T1596 T1596.005 T1590.005],
      "sitemap" => %w[T1596],
      "source_maps" => %w[T1592.002 T1213],
      "spa_routes" => %w[T1596],
      "spring_actuator" => %w[T1592.002 T1213 T1552.001],
      "sri" => %w[T1195.002],
      "ssh" => %w[T1046 T1592.002],
      "ssdp" => %w[T1046],
      "subdomain_takeover" => %w[T1584.001],
      "subdomains" => %w[T1596.001],
      "swagger" => %w[T1596 T1213],
      "tech_fingerprint" => %w[T1592.002],
      "third_parties" => %w[T1592.002],
      "tls" => %w[T1592.002],
      "tls_deep" => %w[T1595.002],
      "verbose_errors" => %w[T1592.002],
      "waf_cdn" => %w[T1592.002 T1596.004],
      "vcs_dirs" => %w[T1595.003 T1552.001 T1213],
      "wayback" => %w[T1593 T1596],
      "websocket_endpoints" => %w[T1596],
      "well_known" => %w[T1596],
      "wifi" => %w[T1016 T1590],
      "wordpress" => %w[T1592.002 T1596],
      "zone_transfer" => %w[T1590.002]
    }.transform_values(&:freeze).freeze

    AGGREGATORS = %w[all report].freeze
    ALL_TECHNIQUES = MODULE_TECHNIQUES.values.flatten.uniq.sort.freeze

    # Resolves technique IDs into { id:, name:, tactic: } hashes for output.
    def self.techniques(ids)
      Array(ids).map do |id|
        info = TECHNIQUES[id] || {}

        { id: id, name: info[:name], tactic: info[:tactic] }
      end
    end

    # Resolves the complete mapping for a module. Aggregators return every
    # technique used by the module index.
    def self.for_module(name)
      key = name.to_s.downcase
      ids = AGGREGATORS.include?(key) ? ALL_TECHNIQUES : MODULE_TECHNIQUES[key]
      techniques(ids)
    end

    def self.covered_module?(name)
      key = name.to_s.downcase
      AGGREGATORS.include?(key) || MODULE_TECHNIQUES.key?(key)
    end

    # Adds the module-level `mitre` field to a result hash without overwriting
    # a mapping a scanner already provided.
    def self.attach(result, name)
      return result unless result.is_a?(Hash)
      return result if result.key?(:mitre)

      mapping = for_module(name)
      result[:mitre] = mapping unless mapping.empty?
      result
    end
  end
end
