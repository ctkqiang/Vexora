# frozen_string_literal: true

require "resolv"

require "Vexora/http"

module Vexora
  module MxProvider
    # Resolves MX records and attributes the domain to a mail provider.
    class Scanner
      MITRE = ["T1590.002"].freeze

      PROVIDERS = {
        /google|googlemail|gmail/ => "Google Workspace",
        /outlook|protection\.outlook|microsoft|office365/ => "Microsoft 365",
        /pphosted|proofpoint/ => "Proofpoint",
        /mimecast/ => "Mimecast",
        /amazonses|amazonaws/ => "Amazon SES",
        /zoho/ => "Zoho",
        /messagelabs|symantec/ => "Symantec",
        /barracuda/ => "Barracuda",
        /mailgun/ => "Mailgun",
        /sendgrid/ => "SendGrid",
        /yandex/ => "Yandex",
        /qq\.com|tencent/ => "Tencent",
        /fastmail/ => "Fastmail",
        /protonmail|proton\.me/ => "Proton"
      }.freeze

      def initialize(domain, resolver: nil)
        @domain = domain.to_s.strip.downcase
        @resolver = resolver || Resolv::DNS.new
      end

      def scan
        exchanges = mx_records
        return { domain: @domain, error: "No MX records found" } if exchanges.empty?

        {
          domain: @domain,
          mx: exchanges,
          providers: providers(exchanges),
          findings: [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { domain: @domain, error: "MX lookup failed: #{e.message}" }
      end

      private

      def mx_records
        @resolver.getresources(@domain, Resolv::DNS::Resource::IN::MX).map do |resource|
          "#{resource.preference} #{resource.exchange}"
        end.sort
      end

      def providers(exchanges)
        exchanges.map { |exchange| provider_for(exchange) }.compact.uniq
      end

      def provider_for(exchange)
        match = PROVIDERS.find { |pattern, _provider| exchange.match?(pattern) }
        match&.last
      end
    end
  end
end
