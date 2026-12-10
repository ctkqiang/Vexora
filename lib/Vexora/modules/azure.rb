# frozen_string_literal: true

require "Vexora/modules/azure/scanner"

module Vexora
  module Modules
    # Azure reconnaissance module.
    #
    # Finds Azure blob containers and App Service / tenant references in the
    # page and its scripts, then checks containers for public listing.
    class Azure < Vexora::Module
      describe "azure",
               "Find Azure blob containers and App Service references; test blobs for public listing.",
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

      option "MAX_CONTAINERS",
             description: "Maximum number of blob containers to probe",
             default: 10

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        Vexora::Azure::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i,
          max_containers: self["MAX_CONTAINERS"].to_i,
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
