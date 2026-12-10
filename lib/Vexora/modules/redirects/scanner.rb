# frozen_string_literal: true

require "uri"

require "Vexora/http"

module Vexora
  module Redirects
    # Walks the redirect chain without following it automatically and reports
    # weak hops.
    class Scanner
      MITRE = ["T1592.002"].freeze
      REDIRECT_STATUSES = [301, 302, 303, 307, 308].freeze

      def initialize(url, max_hops: 10, timeout: 10)
        @url = Vexora::HTTP.normalize(url)
        @max_hops = max_hops
        @timeout = timeout
      end

      def scan
        chain = walk
        return { url: @url, error: "Failed to retrieve page" } if chain.empty?

        {
          url: @url,
          hops: chain.size - 1,
          final_url: chain.last[:url],
          chain: chain,
          findings: findings(chain)
        }
      end

      private

      def walk
        chain = []
        current = @url

        @max_hops.times do
          response = Vexora::HTTP.request(current, open_timeout: @timeout, read_timeout: @timeout)
          break unless response

          location = response["location"]
          chain << { url: current, status: response.code.to_i, location: location }
          break unless REDIRECT_STATUSES.include?(response.code.to_i) && location

          current = Vexora::HTTP.join(current, location)
          break unless current
        end

        chain
      end

      def findings(chain)
        results = []
        results << finding("http_hop", "medium", "The redirect chain passes through plain HTTP") if http_hop?(chain)
        if external_redirect?(chain)
          results << finding("external_redirect", "low", "A redirect leaves the original registrable domain")
        end
        results << finding("long_redirect_chain", "low", "Redirect chain longer than 6 hops") if chain.size > 6
        results
      end

      def http_hop?(chain)
        chain.any? { |hop| hop[:url].start_with?("http://") }
      end

      def external_redirect?(chain)
        hosts = chain.map { |hop| host_of(hop[:url]) || host_of(hop[:location]) }.compact
        return false if hosts.size < 2

        base = registrable(hosts.first)
        hosts.any? { |host| registrable(host) != base }
      end

      def host_of(url)
        url && URI.parse(Vexora::HTTP.normalize(url)).host
      rescue URI::Error
        nil
      end

      def registrable(host)
        host.to_s.split(".").last(2).join(".")
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "redirects",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
