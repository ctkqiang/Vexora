# frozen_string_literal: true

require "Vexora/modules/sitemap/scanner"

module Vexora
  module Modules
    # Sitemap discovery module.
    #
    # Parses sitemap documents (including sitemap indexes) for URLs and flags
    # sensitive-looking paths that the site publishes to crawlers.
    class Sitemap < Vexora::Module
      describe "sitemap",
               "Parse sitemap.xml (and nested sitemap indexes) for URLs and sensitive paths.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Target URL to scan",
             required: true

      option "MAX_SITEMAPS",
             description: "Maximum number of sitemap documents to fetch",
             default: 5

      option "MAX_URLS",
             description: "Maximum number of sitemap URLs to return",
             default: 100

      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        result = Vexora::Sitemap::Scanner.new(
          self["TARGET"],
          max_sitemaps: self["MAX_SITEMAPS"].to_i,
          max_urls: self["MAX_URLS"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan

        result
      end
    end
  end
end
