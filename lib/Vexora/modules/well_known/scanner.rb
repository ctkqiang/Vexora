# frozen_string_literal: true

require "Vexora/probe"

module Vexora
  module WellKnown
    # Probes common /.well-known/ URIs for reachable metadata documents.
    class Scanner
      MITRE = ["T1596"].freeze

      PATHS = {
        "/.well-known/security.txt" => "security_txt",
        "/.well-known/change-password" => "change_password",
        "/.well-known/openid-configuration" => "openid_configuration",
        "/.well-known/oauth-authorization-server" => "oauth_metadata",
        "/.well-known/assetlinks.json" => "assetlinks",
        "/.well-known/apple-app-site-association" => "apple_app_site_association",
        "/.well-known/mta-sts.txt" => "mta_sts",
        "/.well-known/host-meta" => "host_meta",
        "/.well-known/webfinger" => "webfinger"
      }.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        results = Vexora::Probe.paths(@base, PATHS.keys, http: @http, timeout: @timeout)

        {
          url: @base,
          probed: PATHS.keys.uniq.size,
          findings: results.map { |result| finding(result) }
        }
      end

      private

      def finding(result)
        {
          type: PATHS[result[:path]],
          category: "well_known",
          severity: "low",
          path: result[:path],
          url: result[:url],
          status: result[:status],
          bytes: result[:body].bytesize,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
