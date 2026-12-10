# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module Azure
    # Extracts Azure storage and hosting references from the page and its
    # scripts, then probes blob containers for public listing.
    class Scanner
      MITRE = ["T1530", "T1596"].freeze
      BLOB = %r{https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-zA-Z0-9-]{3,63})}i.freeze
      APP_SERVICE = %r{https?://([a-z0-9-]+)\.azurewebsites\.net}i.freeze
      CLOUDAPP = %r{https?://([a-z0-9-]+)\.cloudapp\.azure\.com}i.freeze
      TENANT = %r{https?://login\.microsoftonline\.com/([0-9a-f-]{36}|[a-z0-9.-]+)}i.freeze
      LISTING = /<EnumerationResults\b/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10, max_containers: 10, max_scripts: 25, scan_scripts: true)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @max_containers = [max_containers.to_i, 1].max
        @max_scripts = max_scripts.to_i
        @scan_scripts = scan_scripts
      end

      def scan
        response, final_url = @http.fetch(@url)
        return { url: @url, error: "Failed to retrieve page" } unless response

        resources = [{ url: final_url || @url, content: response.body.to_s.dup.force_encoding("UTF-8") }]
        resources.concat(fetch_scripts(resources.first)) if @scan_scripts

        containers = extract_containers(resources)
        probes = containers.first(@max_containers).map { |container| probe_container(container) }
        findings = probes.select { |probe| probe[:public] }.map { |probe| finding(probe) }
        app_services = extract_hosts(resources, APP_SERVICE)
        cloudapp = extract_hosts(resources, CLOUDAPP)

        {
          url: @url,
          blob_containers: probes,
          app_services: app_services,
          cloudapp: cloudapp,
          tenants: extract_hosts(resources, TENANT),
          findings: findings,
          summary: {
            containers: probes.size,
            public_containers: findings.size,
            app_services: app_services.size
          }
        }
      end

      private

      def fetch_scripts(page)
        Vexora::HTTP.extract_script_urls(page[:content], page[:url]).first(@max_scripts).map do |script_url|
          response, final_url = @http.fetch(script_url)
          next nil unless response

          { url: final_url || script_url, content: response.body.to_s.dup.force_encoding("UTF-8") }
        end.compact
      end

      def extract_containers(resources)
        found = {}

        resources.each do |resource|
          resource[:content].to_s.scan(BLOB).each do |account, container|
            key = "#{account.downcase}/#{container.downcase}"
            found[key] ||= {
              account: account.downcase,
              container: container.downcase,
              sources: []
            }
            found[key][:sources] << resource[:url]
          end
        end

        found.values.map { |entry| entry.merge(sources: entry[:sources].uniq) }
      end

      def extract_hosts(resources, pattern)
        resources.flat_map { |resource| resource[:content].to_s.scan(pattern).flatten }
                 .map(&:downcase).uniq.sort
      end

      def probe_container(container)
        listing_url = "https://#{container[:account]}.blob.core.windows.net/" \
                      "#{container[:container]}?restype=container&comp=list&maxresults=1"
        response = @http.request(listing_url, open_timeout: @timeout, read_timeout: @timeout)
        status = response&.code&.to_i
        public = status == 200 && response.body.to_s.match?(LISTING)

        {
          account: container[:account],
          container: container[:container],
          sources: container[:sources],
          listing_url: listing_url,
          status: status,
          public: public
        }
      end

      def finding(probe)
        {
          type: "azure_blob_public_listing",
          category: "azure",
          severity: "high",
          account: probe[:account],
          container: probe[:container],
          url: probe[:listing_url],
          description: "Azure blob container allows public listing",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
