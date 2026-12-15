# frozen_string_literal: true

require "Vexora/modules/k8s_dashboard/scanner"

module Vexora
  module Modules
    # Kubernetes Dashboard exposure module.
    class K8sDashboard < Vexora::Module
      describe "k8s_dashboard",
               "Fingerprint the Kubernetes Dashboard and probe its API for unauthenticated " \
               "namespace, user and settings access.",
               author: "哪吒网络安全的钟智强"

      option "TARGET", description: "Kubernetes Dashboard URL to scan", required: true
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::K8sDashboard::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
