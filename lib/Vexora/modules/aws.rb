# frozen_string_literal: true

require "Vexora/modules/aws/scanner"

module Vexora
  module Modules
    # AWS reconnaissance module.
    #
    # Finds S3 bucket references in the page and its scripts, then checks each
    # bucket for public object listing. CloudFront distributions are inventoried
    # alongside the buckets.
    class Aws < Vexora::Module
      describe "aws",
               "Find S3 bucket references and test them for public listing; inventory CloudFront.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "SCAN_SCRIPTS",
             description: "Fetch and scan same-origin linked scripts (true/false)",
             default: true

      option "MAX_SCRIPTS",
             description: "Maximum number of same-origin scripts to fetch",
             default: 25

      option "MAX_BUCKETS",
             description: "Maximum number of S3 buckets to probe",
             default: 10

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        Vexora::Aws::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i,
          max_buckets: self["MAX_BUCKETS"].to_i,
          max_scripts: self["MAX_SCRIPTS"].to_i,
          scan_scripts: truthy?(self["SCAN_SCRIPTS"])
        ).scan
      end

      private

      def truthy?(value)
        %w[1 true yes y on].include?(value.to_s.strip.downcase)
      end
    end
  end
end
