# frozen_string_literal: true

module ReconTool
  module Modules
    # Shared base for modules that analyse an HTTP response (headers only).
    class ResponseModule < ReconTool::Module
      option "TARGET", description: "Target URL to scan", required: true
      option "RED_TEAM_NOTE",
             description: "Justification message for the red team / detection tuning",
             required: true
      option "MAX_REDIRECTS", description: "Maximum number of redirects to follow", default: 5

      def scanner_class
        raise NotImplementedError, "#{self.class} must implement #scanner_class"
      end

      def scanner_options
        { max_redirects: self["MAX_REDIRECTS"].to_i, scan_scripts: false }
      end

      def run
        result = scanner_class.new(self["TARGET"], **scanner_options).scan
        result[:red_team_note] = self["RED_TEAM_NOTE"].to_s.strip
        result
      end
    end

    # Shared base for modules that also fetch same-origin linked scripts.
    class PageModule < ResponseModule
      option "SCAN_SCRIPTS",
             description: "Fetch and scan same-origin linked scripts (true/false)",
             default: true
      option "MAX_SCRIPTS",
             description: "Maximum number of same-origin scripts to fetch",
             default: 25

      def scanner_options
        {
          max_redirects: self["MAX_REDIRECTS"].to_i,
          max_scripts: self["MAX_SCRIPTS"].to_i,
          scan_scripts: truthy?(self["SCAN_SCRIPTS"])
        }
      end

      private

      def truthy?(value)
        %w[1 true yes y on].include?(value.to_s.strip.downcase)
      end
    end
  end
end

# Neither base class is a runnable module.
ReconTool::Registry.modules.delete(ReconTool::Modules::ResponseModule)
ReconTool::Registry.modules.delete(ReconTool::Modules::PageModule)
