# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module Sitemap
    # Parses robots.txt sitemap declarations, sitemap indexes and sitemap
    # documents, then flags published URLs that look administrative or
    # sensitive.
    class Scanner
      MITRE = ["T1596"].freeze

      DEFAULT_PATHS = ["/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml"].freeze
      INTERESTING = /
        admin|api|internal|backup|private|config|staging|dev|test|secret|hidden|debug|upload|export
      /ix.freeze
      LOC = /<loc>\s*([^<\s]+)\s*<\/loc>/i.freeze
      INDEX = /<sitemapindex\b/i.freeze
      DOCUMENT = /<(?:urlset|sitemapindex)\b/i.freeze
      HTML_ENTITIES = {
        "amp" => "&", "lt" => "<", "gt" => ">", "quot" => '"', "apos" => "'"
      }.freeze
      HTML_ENTITY = /&(?:#x([0-9a-fA-F]+)|#(\d+)|(amp|lt|gt|quot|apos));/.freeze

      def initialize(url, max_sitemaps: 5, max_urls: 100, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @max_sitemaps = [max_sitemaps.to_i, 1].max
        @max_urls = [max_urls.to_i, 1].max
        @http = http
        @timeout = timeout
      end

      def scan
        documents = []
        urls = []
        visited = {}
        queue = seeds

        until queue.empty? || documents.size >= @max_sitemaps
          location = queue.shift
          next if location.nil? || visited[location]

          visited[location] = true
          body = fetch_body(location)
          next unless body && body.match?(DOCUMENT)

          index = body.match?(INDEX)
          documents << { url: location, type: index ? "sitemap_index" : "urlset", bytes: body.bytesize }

          entries = locations(body, location)
          if index
            queue.concat(entries.reject { |entry| visited[entry] })
          else
            urls.concat(entries)
          end

          break if urls.size >= @max_urls
        end

        return { url: @base, error: "No sitemap found" } if documents.empty?

        urls = urls.uniq.first(@max_urls)
        interesting = urls.select { |url| url.match?(INTERESTING) }

        {
          url: @base,
          sitemaps: documents,
          urls: urls,
          interesting: interesting,
          findings: interesting.map { |url| finding(url) },
          summary: {
            sitemaps: documents.size,
            urls: urls.size,
            interesting: interesting.size
          }
        }
      end

      private

      def seeds
        declared = robots_sitemaps
        candidates = declared + DEFAULT_PATHS

        candidates.map { |entry| Vexora::HTTP.join(@base, entry) }.compact.uniq.first(@max_sitemaps)
      end

      def robots_sitemaps
        body = fetch_body(Vexora::HTTP.join(@base, "/robots.txt"))
        return [] unless body

        body.each_line.map do |line|
          directive, value = line.split(":", 2)
          next unless value && directive.to_s.strip.casecmp("sitemap").zero?

          value.strip
        end.compact
      end

      def fetch_body(location)
        return nil unless location

        response, = @http.fetch(location, max_redirects: 5)
        return nil unless response && response.code.to_i == 200

        body = response.body.to_s
        body.empty? ? nil : body
      end

      def locations(body, base)
        body.scan(LOC).flatten.map do |entry|
          Vexora::HTTP.join(base, unescape_html(entry.strip))
        end.compact.uniq
      end

      def unescape_html(value)
        value.to_s.gsub(HTML_ENTITY) do
          hex = Regexp.last_match(1)
          decimal = Regexp.last_match(2)
          named = Regexp.last_match(3)
          if hex
            [hex.to_i(16)].pack("U")
          elsif decimal
            [decimal.to_i].pack("U")
          else
            HTML_ENTITIES.fetch(named, "")
          end
        end
      end

      def finding(url)
        {
          type: "interesting_sitemap_url",
          category: "sitemap",
          severity: "low",
          url: url,
          description: "Sitemap publishes a sensitive-looking path",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
