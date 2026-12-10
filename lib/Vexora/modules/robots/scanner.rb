# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module Robots
    # Parses robots.txt (and sitemap.xml) for disallowed paths and sitemaps.
    class Scanner
      MITRE = ["T1596"].freeze
      INTERESTING = /admin|api|internal|backup|private|config|staging|dev|test|secret|hidden|debug/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        body = fetch("/robots.txt")
        return { url: @base, error: "No robots.txt found" } unless body

        directives = parse(body)
        {
          url: @base,
          robots_url: Vexora::HTTP.join(@base, "/robots.txt"),
          disallow: directives[:disallow],
          allow: directives[:allow],
          sitemaps: sitemaps(directives),
          findings: findings(directives)
        }
      end

      private

      def fetch(path)
        response, = @http.fetch(Vexora::HTTP.join(@base, path))
        response && response.code.to_i == 200 ? response.body.to_s : nil
      end

      def parse(body)
        result = { disallow: [], allow: [], sitemaps: [] }

        body.each_line do |line|
          directive, value = line.split(":", 2)
          next unless value

          key = directive.to_s.strip.downcase
          value = value.strip
          result[:disallow] << value if key == "disallow" && !value.empty?
          result[:allow] << value if key == "allow" && !value.empty?
          result[:sitemaps] << value if key == "sitemap" && !value.empty?
        end

        result
      end

      def sitemaps(directives)
        (directives[:sitemaps] + [Vexora::HTTP.join(@base, "/sitemap.xml")]).compact.uniq
      end

      def findings(directives)
        directives[:disallow].select { |path| path.match?(INTERESTING) }.uniq.map do |path|
          {
            type: "interesting_disallow",
            category: "robots",
            path: path,
            description: "robots.txt disallows a sensitive-looking path",
            mitre: Vexora::Mitre.techniques(MITRE)
          }
        end
      end
    end
  end
end
