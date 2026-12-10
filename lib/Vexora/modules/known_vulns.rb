# frozen_string_literal: true

require "Vexora/modules/known_vulns/scanner"

module Vexora
  module Modules
    # Version-to-CVE correlation module.
    class KnownVulns < Vexora::Module
      describe "known_vulns",
               "Fingerprint the target, then look up known CVEs for the detected software versions.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to scan", required: true
      option "MAX_PRODUCTS", description: "Maximum number of products to query", default: 10
      option "PER_PRODUCT", description: "Maximum number of CVEs per product", default: 5
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 15

      def run
        result = Vexora::KnownVulns::Scanner.new(
          self["TARGET"],
          max_products: self["MAX_PRODUCTS"].to_i,
          per_product: self["PER_PRODUCT"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
