# frozen_string_literal: true

require "Vexora/framework/page_module"
require "Vexora/modules/cloud_buckets/scanner"

module Vexora
  module Modules
    # Cloud storage bucket discovery module.
    class CloudBuckets < Vexora::Modules::PageModule
      describe "cloud_buckets",
               "Find references to S3, GCS, Azure and Spaces buckets in the page and its scripts.",
               author: "哪吒网络安全的钟智强"

      def scanner_class
        Vexora::CloudBuckets::Scanner
      end
    end
  end
end
