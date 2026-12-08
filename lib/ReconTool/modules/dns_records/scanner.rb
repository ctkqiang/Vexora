# frozen_string_literal: true

require "resolv"

require "ReconTool/http"

module ReconTool
  module Dns
    # Pure helpers for interpreting DNS records (kept separate so they can be
    # tested without a resolver).
    module Records
      module_function

      def spf(txt_records)
        Array(txt_records).find { |record| record.to_s.downcase.start_with?("v=spf1") }
      end

      def dmarc(txt_records)
        Array(txt_records).find { |record| record.to_s.downcase.start_with?("v=dmarc1") }
      end

      def summarize(domain, records, dmarc_txt)
        {
          domain: domain,
          records: records,
          spf: spf(records["TXT"]),
          dmarc: dmarc(dmarc_txt)
        }
      end
    end

    # Collects DNS records for a domain using Resolv.
    class Scanner
      MITRE = ["T1590.002"].freeze

      TYPES = {
        "A" => Resolv::DNS::Resource::IN::A,
        "AAAA" => Resolv::DNS::Resource::IN::AAAA,
        "MX" => Resolv::DNS::Resource::IN::MX,
        "NS" => Resolv::DNS::Resource::IN::NS,
        "TXT" => Resolv::DNS::Resource::IN::TXT,
        "CNAME" => Resolv::DNS::Resource::IN::CNAME
      }.freeze

      def initialize(domain, resolver: nil)
        @domain = domain.to_s.strip
        @resolver = resolver || Resolv::DNS.new
      end

      def scan
        records = collect
        result = ReconTool::Dns::Records.summarize(@domain, records, dmarc_records)
        result[:findings] = findings(result)
        result[:mitre] = ReconTool::Mitre.techniques(MITRE)
        result
      rescue StandardError => e
        { domain: @domain, error: "DNS lookup failed: #{e.message}" }
      end

      private

      def collect
        TYPES.each_with_object({}) do |(type, klass), acc|
          values = @resolver.getresources(@domain, klass).map { |resource| render(type, resource) }.compact
          acc[type] = values.uniq.sort unless values.empty?
        end
      rescue StandardError
        {}
      end

      def dmarc_records
        @resolver.getresources("_dmarc.#{@domain}", Resolv::DNS::Resource::IN::TXT).map do |resource|
          resource.strings.join
        end
      rescue StandardError
        []
      end

      def render(type, resource)
        case type
        when "A", "AAAA" then resource.address.to_s
        when "MX" then "#{resource.preference} #{resource.exchange}"
        when "NS", "CNAME" then resource.name.to_s
        when "TXT" then resource.strings.join
        end
      end

      def findings(result)
        results = []
        results << finding("missing_spf", "low", "No SPF record published") unless result[:spf]
        results << finding("missing_dmarc", "low", "No DMARC record published") unless result[:dmarc]
        results
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "dns",
          severity: severity,
          description: description,
          mitre: ReconTool::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
