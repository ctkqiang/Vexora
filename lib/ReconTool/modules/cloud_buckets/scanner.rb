# frozen_string_literal: true

require "ReconTool/page_scanner"

module ReconTool
  module CloudBuckets
    # Finds references to cloud storage buckets that can seed enumeration.
    class Scanner < ReconTool::PageScanner
      MITRE = ["T1530"].freeze

      SIGNATURES = [
        {
          provider: "AWS S3",
          type: "s3_bucket",
          pattern: %r{\bhttps?://([a-z0-9][a-z0-9.-]{1,61})\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com}
        },
        {
          provider: "AWS S3",
          type: "s3_bucket",
          pattern: %r{\bs3://([a-z0-9][a-z0-9.-]{1,61})}
        },
        {
          provider: "Google Cloud Storage",
          type: "gcs_bucket",
          pattern: %r{https?://(storage\.googleapis\.com/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+\.storage\.googleapis\.com)}
        },
        {
          provider: "Azure Blob Storage",
          type: "azure_blob",
          pattern: %r{https?://([a-z0-9]{3,24}\.blob\.core\.windows\.net)}
        },
        {
          provider: "DigitalOcean Spaces",
          type: "do_space",
          pattern: %r{https?://([a-z0-9.-]+\.digitaloceanspaces\.com)}
        }
      ].freeze

      def analyze(_response, resources)
        findings = resources.flat_map { |resource| resource_findings(resource) }

        {
          url: @url,
          buckets: findings.size,
          findings: dedupe(findings)
        }
      end

      private

      def resource_findings(resource)
        SIGNATURES.flat_map do |signature|
          resource[:content].scan(signature[:pattern]).flatten.map do |match|
            bucket = normalize(match)
            {
              type: signature[:type],
              category: "cloud_storage",
              provider: signature[:provider],
              bucket: bucket,
              source: resource[:url],
              mitre: ReconTool::Mitre.techniques(MITRE)
            }
          end
        end
      end

      def normalize(match)
        match.sub(%r{\As3://}, "").sub(%r{\Ahttps?://}, "").split("/").first
      end

      def dedupe(findings)
        findings.uniq { |finding| finding[:bucket] }
      end
    end
  end
end
