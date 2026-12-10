# frozen_string_literal: true

require "Vexora/dns_query"
require "Vexora/http"

module Vexora
  module Dnssec
    # Checks for DNSKEY and DS records to determine whether DNSSEC is in use.
    class Scanner
      MITRE = ["T1590.002"].freeze

      def initialize(domain, query: nil, timeout: 5)
        @domain = domain.to_s.strip.downcase
        @query = query || method(:dns_query)
        @timeout = timeout
      end

      def scan
        dnskey = @query.call(@domain, :dnskey)
        ds = @query.call(@domain, :ds)

        dnskey_count = count(dnskey, "DNSKEY")
        ds_count = count(ds, "DS")
        enabled = (dnskey_count + ds_count).positive?

        {
          domain: @domain,
          dnssec: enabled,
          dnskey_records: dnskey_count,
          ds_records: ds_count,
          findings: enabled ? [] : [finding],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { domain: @domain, error: "DNSSEC lookup failed: #{e.message}" }
      end

      private

      def dns_query(name, type)
        Vexora::DnsQuery.query(name, type, timeout: @timeout)
      end

      def count(response, type)
        Array(response && response[:answers]).count { |record| record[:type] == type }
      end

      def finding
        {
          type: "missing_dnssec",
          category: "dnssec",
          severity: "low",
          description: "The domain does not publish DNSSEC records",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
