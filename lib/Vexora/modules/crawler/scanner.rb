# frozen_string_literal: true

require "uri"

require "Vexora/http"

module Vexora
  module Crawler
    # Breadth-first crawl of same-origin links, bounded by page and depth caps.
    class Scanner
      MITRE = ["T1595.002"].freeze
      LINK = /<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/i.freeze
      NOISE = /\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|css|js|map|pdf|zip)(?:\?|$)/i.freeze

      def initialize(url, http: Vexora::HTTP, max_pages: 50, max_depth: 2, timeout: 10)
        @start = Vexora::HTTP.normalize(url)
        @http = http
        @max_pages = max_pages
        @max_depth = max_depth
        @timeout = timeout
      end

      def scan
        pages = crawl
        return { url: @start, error: "Failed to retrieve page" } if pages.empty?

        {
          url: @start,
          pages_crawled: pages.size,
          links: pages.values.flatten.uniq.size,
          findings: pages.map { |url, links| finding(url, links) }
        }
      end

      private

      def crawl
        visited = {}
        queue = [[@start, 0]]

        until queue.empty? || visited.size >= @max_pages
          url, depth = queue.shift
          next if visited.key?(url)

          body = fetch(url)
          visited[url] = body ? links_in(body, url) : []
          next if depth >= @max_depth

          (visited[url] || []).each { |link| queue << [link, depth + 1] }
        end

        visited
      end

      def fetch(url)
        response, = @http.fetch(url)
        response && response.code.to_i == 200 ? response.body.to_s : nil
      end

      def links_in(body, base_url)
        body.scan(LINK).flatten.map { |href| normalize_link(href, base_url) }.compact.uniq
      end

      def normalize_link(href, base_url)
        absolute = Vexora::HTTP.join(base_url, href.strip)
        return nil unless absolute
        return nil if absolute.match?(NOISE)
        return nil unless Vexora::HTTP.same_origin?(absolute, @start)

        absolute.split("#").first
      rescue URI::Error
        nil
      end

      def finding(url, links)
        {
          type: "crawled_page",
          category: "crawler",
          url: url,
          links: links.size,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
