# frozen_string_literal: true

require "json"
require "uri"

require "Vexora/http"
require "Vexora/modules/tech_fingerprint/scanner"

module Vexora
  module KnownVulns
    # Reuses the technology fingerprint to build product/version pairs, then
    # queries the NVD for matching CVEs.
    class Scanner
      MITRE = ["T1595.002"].freeze
      NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
      VERSION = /(\d+\.\d+(?:\.\d+)?)/.freeze

      def initialize(url, http: Vexora::HTTP, max_products: 10, per_product: 5, timeout: 15)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @max_products = max_products
        @per_product = per_product
        @timeout = timeout
      end

      def scan
        products = products_from(fingerprint)
        findings = products.first(@max_products).flat_map { |product| cves_for(product) }

        {
          url: @url,
          products: products.map { |product| product[:product] },
          cve_count: findings.size,
          findings: findings
        }
      end

      private

      def fingerprint
        Vexora::TechFingerprint::Scanner.new(@url, scan_scripts: false).scan
      end

      def products_from(result)
        products = Array(result && result[:findings]).map do |finding|
          version = finding[:evidence].to_s[VERSION, 1]
          next nil unless version

          { label: finding[:label], version: version, product: "#{finding[:label]} #{version}" }
        end.compact

        products.uniq { |product| product[:product] }
      end

      def cves_for(product)
        body = @http.fetch_text(
          "#{NVD}?keywordSearch=#{URI.encode_www_form_component(product[:product])}" \
          "&resultsPerPage=#{@per_product}",
          max_redirects: 3
        )
        return [] unless body

        parse(body, product)
      rescue StandardError
        []
      end

      def parse(body, product)
        parsed = JSON.parse(body)
        Array(parsed["vulnerabilities"]).map do |entry|
          cve = entry["cve"] || {}
          next nil unless cve["id"]

          {
            type: "known_cve",
            category: "known_vulns",
            severity: severity(cve),
            cve: cve["id"],
            product: product[:product],
            description: description(cve),
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end.compact
      rescue JSON::ParserError
        []
      end

      def severity(cve)
        metrics = cve["metrics"] || {}
        data = first_metric(metrics, "cvssMetricV31") || first_metric(metrics, "cvssMetricV30") ||
               first_metric(metrics, "cvssMetricV2")
        data && (data["baseSeverity"] || data.dig("cvssData", "baseSeverity")) || "unknown"
      end

      def first_metric(metrics, key)
        Array(metrics[key]).first
      end

      def description(cve)
        entry = Array(cve["descriptions"]).find { |item| item["lang"] == "en" }
        entry && entry["value"].to_s[0, 240]
      end
    end
  end
end
