# frozen_string_literal: true

module ReconTool
  # MITRE ATT&CK techniques referenced by the scanner modules, resolved into
  # names and tactics when findings are returned.
  module Mitre
    TECHNIQUES = {
      "T1589.002" => {
        name: "Gather Victim Identity Information: Email Addresses",
        tactic: "Reconnaissance"
      },
      "T1590.002" => {
        name: "Gather Victim Network Information: DNS",
        tactic: "Reconnaissance"
      },
      "T1592.002" => {
        name: "Gather Victim Host Information: Software",
        tactic: "Reconnaissance"
      },
      "T1595.002" => {
        name: "Active Scanning: Vulnerability Scanning",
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
      "T1596.003" => {
        name: "Search Open Technical Databases: Digital Certificates",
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
      }
    }.freeze

    # Resolves technique IDs into { id:, name:, tactic: } hashes for output.
    def self.techniques(ids)
      Array(ids).map do |id|
        info = TECHNIQUES[id] || {}

        { id: id, name: info[:name], tactic: info[:tactic] }
      end
    end
  end
end
