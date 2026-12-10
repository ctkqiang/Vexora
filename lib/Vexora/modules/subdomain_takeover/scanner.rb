# frozen_string_literal: true

require "resolv"

require "Vexora/http"

module Vexora
  module SubdomainTakeover
    # Follows CNAME chains and matches the target against services that can be
    # claimed when the backing resource no longer exists.
    class Scanner
      MITRE = ["T1584.001"].freeze
      MAX_HOPS = 6

      FINGERPRINTS = {
        /\.s3[.-][a-z0-9-]*\.amazonaws\.com\z/ => "AWS S3",
        /\.s3\.amazonaws\.com\z/ => "AWS S3",
        /\.herokuapp\.com\z/ => "Heroku",
        /\.herokudns\.com\z/ => "Heroku",
        /\.github\.io\z/ => "GitHub Pages",
        /\.cloudfront\.net\z/ => "Amazon CloudFront",
        /\.azurewebsites\.net\z/ => "Azure App Service",
        /\.cloudapp\.azure\.com\z/ => "Azure",
        /\.trafficmanager\.net\z/ => "Azure Traffic Manager",
        /\.fastly\.net\z/ => "Fastly",
        /\.pantheonsite\.io\z/ => "Pantheon",
        /\.wordpress\.com\z/ => "WordPress.com",
        /\.surge\.sh\z/ => "Surge",
        /\.bitbucket\.io\z/ => "Bitbucket",
        /\.readthedocs\.io\z/ => "Read the Docs",
        /\.ghost\.io\z/ => "Ghost",
        /\.zendesk\.com\z/ => "Zendesk",
        /\.statuspage\.io\z/ => "Statuspage",
        /\.myshopify\.com\z/ => "Shopify",
        /\.netlify\.app\z/ => "Netlify"
      }.freeze

      def initialize(domain, resolver: nil)
        @domain = domain.to_s.strip.downcase
        @resolver = resolver || Resolv::DNS.new
      end

      def scan
        chain = cname_chain
        return { domain: @domain, error: "No CNAME record" } if chain.empty?

        target = chain.last
        provider = provider_for(target)

        {
          domain: @domain,
          cname_chain: chain,
          dangling: !provider.nil?,
          findings: provider ? [finding(target, provider)] : [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { domain: @domain, error: "DNS lookup failed: #{e.message}" }
      end

      private

      def cname_chain
        chain = []
        current = @domain

        MAX_HOPS.times do
          resources = @resolver.getresources(current, Resolv::DNS::Resource::IN::CNAME)
          break if resources.empty?

          current = resources.first.name.to_s
          chain << current
        end

        chain
      end

      def provider_for(target)
        match = FINGERPRINTS.find { |pattern, _provider| target.match?(pattern) }
        match&.last
      end

      def finding(target, provider)
        {
          type: "dangling_cname",
          category: "subdomain_takeover",
          severity: "high",
          cname: target,
          provider: provider,
          description: "CNAME points at #{provider}, which may be claimable",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
