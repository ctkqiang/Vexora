# frozen_string_literal: true

require "Vexora/http"

module Vexora
  module Aws
    # Extracts S3 bucket references from the page and its scripts, probes each
    # bucket for public listing, and inventories CloudFront distributions.
    class Scanner
      MITRE = ["T1530", "T1596"].freeze
      BUCKET_PATTERNS = [
        %r{https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com}i,
        %r{https?://s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])}i,
        %r{\bs3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\b}i
      ].freeze
      CLOUDFRONT = %r{https?://([a-z0-9]+)\.cloudfront\.net}i.freeze
      LISTING = /<ListBucketResult\b/i.freeze
      REDIRECT_CODES = [301, 400, 403].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10, max_buckets: 10, max_scripts: 25, scan_scripts: true)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @max_buckets = [max_buckets.to_i, 1].max
        @max_scripts = max_scripts.to_i
        @scan_scripts = scan_scripts
      end

      def scan
        response, final_url = @http.fetch(@url)
        return { url: @url, error: "Failed to retrieve page" } unless response

        resources = [{ url: final_url || @url, content: response.body.to_s.dup.force_encoding("UTF-8") }]
        resources.concat(fetch_scripts(resources.first)) if @scan_scripts

        buckets = extract_buckets(resources)
        probes = buckets.first(@max_buckets).map { |bucket| probe_bucket(bucket) }
        findings = probes.select { |probe| probe[:public] }.map { |probe| finding(probe) }
        cloudfront = extract_cloudfront(resources)

        {
          url: @url,
          buckets: probes,
          cloudfront: cloudfront,
          findings: findings,
          summary: {
            buckets: probes.size,
            public_buckets: findings.size,
            cloudfront: cloudfront.size
          }
        }
      end

      private

      def fetch_scripts(page)
        Vexora::HTTP.extract_script_urls(page[:content], page[:url]).first(@max_scripts).map do |script_url|
          response, final_url = @http.fetch(script_url)
          next nil unless response

          { url: final_url || script_url, content: response.body.to_s.dup.force_encoding("UTF-8") }
        end.compact
      end

      def extract_buckets(resources)
        found = {}

        resources.each do |resource|
          content = resource[:content].to_s

          BUCKET_PATTERNS.each do |pattern|
            content.scan(pattern).flatten.each do |bucket|
              name = bucket.to_s.downcase
              next if name.empty?

              found[name] ||= { name: name, sources: [] }
              found[name][:sources] << resource[:url]
            end
          end
        end

        found.values.map { |entry| entry.merge(sources: entry[:sources].uniq) }
      end

      def extract_cloudfront(resources)
        resources.flat_map { |resource| resource[:content].to_s.scan(CLOUDFRONT).flatten }
                 .map(&:downcase).uniq.sort
      end

      def probe_bucket(bucket)
        listing_url = "https://#{bucket[:name]}.s3.amazonaws.com/?list-type=2&max-keys=1"
        response = @http.request(listing_url, open_timeout: @timeout, read_timeout: @timeout)
        status = response&.code&.to_i
        region = response && response["x-amz-bucket-region"]
        public = status == 200 && response.body.to_s.match?(LISTING)

        if !public && region && REDIRECT_CODES.include?(status)
          listing_url = "https://#{bucket[:name]}.s3.#{region}.amazonaws.com/?list-type=2&max-keys=1"
          response = @http.request(listing_url, open_timeout: @timeout, read_timeout: @timeout)
          status = response&.code&.to_i
          public = status == 200 && response.body.to_s.match?(LISTING)
        end

        {
          name: bucket[:name],
          sources: bucket[:sources],
          listing_url: listing_url,
          status: status,
          region: region,
          public: public
        }
      end

      def finding(probe)
        {
          type: "s3_bucket_public_listing",
          category: "aws",
          severity: "high",
          bucket: probe[:name],
          url: probe[:listing_url],
          description: "S3 bucket allows public object listing",
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
