# frozen_string_literal: true

require "Vexora/modules/crawler/scanner"

module Vexora
  module Modules
    # Bounded same-origin crawler module.
    class Crawler < Vexora::Module
      describe "crawler",
               "Crawl a bounded number of same-origin pages and inventory the links found.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Target URL to crawl", required: true
      option "MAX_PAGES", description: "Maximum number of pages to fetch", default: 50
      option "MAX_DEPTH", description: "Maximum crawl depth", default: 2
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        result = Vexora::Crawler::Scanner.new(
          self["TARGET"],
          max_pages: self["MAX_PAGES"].to_i,
          max_depth: self["MAX_DEPTH"].to_i,
          timeout: self["TIMEOUT"].to_i
        ).scan
        result
      end
    end
  end
end
