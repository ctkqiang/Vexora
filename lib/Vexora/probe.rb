# frozen_string_literal: true

require "Vexora/http"

module Vexora
  # Shared helper for modules that probe a fixed list of paths.
  module Probe
    PRESENT = [200, 401, 403].freeze
    EXPOSED = [200].freeze

    module_function

    # Requests each path and returns a hash for the ones that respond with one
    # of the accepted statuses.
    def paths(base, candidates, http: Vexora::HTTP, timeout: 10, statuses: PRESENT)
      candidates.map do |path|
        url = Vexora::HTTP.join(base, path)
        next nil unless url

        response = http.request(url, open_timeout: timeout, read_timeout: timeout)
        next nil unless response

        status = response.code.to_i
        next nil unless statuses.include?(status)

        { path: path, url: url, status: status, body: response.body.to_s }
      end.compact
    end
  end
end
