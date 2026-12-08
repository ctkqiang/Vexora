# frozen_string_literal: true

require "ReconTool/framework/page_module"
require "ReconTool/modules/cloud_buckets/scanner"

module ReconTool
  module Modules
    # Cloud storage bucket discovery module.
    class CloudBuckets < ReconTool::Modules::PageModule
      describe "cloud_buckets",
               "Find references to S3, GCS, Azure and Spaces buckets in the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        ReconTool::CloudBuckets::Scanner
      end
    end
  end
end
