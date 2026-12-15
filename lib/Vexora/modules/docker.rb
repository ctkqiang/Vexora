# frozen_string_literal: true

require "Vexora/modules/docker/scanner"

module Vexora
  module Modules
    # Docker Engine API exposure module.
    class Docker < Vexora::Module
      describe "docker",
               "Probe the Docker Engine API for unauthenticated access and inventory " \
               "containers, images, volumes and networks.",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Docker Engine API URL (e.g. http://host:2375)",
             required: true
      option "TIMEOUT",
             description: "Per-request timeout in seconds",
             default: 10

      def run
        Vexora::Docker::Scanner.new(
          self["TARGET"],
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
