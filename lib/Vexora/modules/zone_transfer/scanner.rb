# frozen_string_literal: true

require "resolv"

require "Vexora/dns_query"
require "Vexora/http"

module Vexora
  module ZoneTransfer
    # Attempts an AXFR against each nameserver and reports any that answer.
    class Scanner
      MITRE = ["T1590.002"].freeze
      MAX_NAMES = 500

      def initialize(domain, resolver: nil, timeout: 10)
        @domain = domain.to_s.strip.downcase
        @resolver = resolver || Resolv::DNS.new
        @timeout = timeout
      end

      def scan
        servers = nameservers
        return { domain: @domain, error: "No nameservers found" } if servers.empty?

        attempts = servers.map { |server| attempt(server) }
        transferred = attempts.select { |entry| entry[:success] }

        {
          domain: @domain,
          nameservers: servers,
          vulnerable: !transferred.empty?,
          attempts: attempts,
          findings: transferred.map { |entry| finding(entry) },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { domain: @domain, error: "Zone transfer failed: #{e.message}" }
      end

      private

      def nameservers
        @resolver.getresources(@domain, Resolv::DNS::Resource::IN::NS).map { |resource| resource.name.to_s }
      rescue StandardError
        []
      end

      def attempt(server)
        records = Vexora::DnsQuery.axfr(@domain, server: server, timeout: @timeout)
        names = records.map { |record| record[:name] }.compact.uniq

        { server: server, success: !records.empty?, records: records.size, names: names.first(MAX_NAMES) }
      rescue StandardError => e
        { server: server, success: false, error: e.message }
      end

      def finding(entry)
        {
          type: "open_zone_transfer",
          category: "zone_transfer",
          severity: "high",
          nameserver: entry[:server],
          records: entry[:records],
          description: "Nameserver allowed a full AXFR zone transfer",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
