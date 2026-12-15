# frozen_string_literal: true

require "securerandom"

require "Vexora/http"

module Vexora
  # Soft-404 calibration shared by path-probing modules. A random path is
  # requested first; responses that match its status/body (or an echo of the
  # requested path in that body) are treated as generic catch-all responses.
  module Soft404
    module_function

    def baseline(http, base, timeout)
      path = "/#{SecureRandom.hex(8)}"
      url = Vexora::HTTP.join(base, path)
      return nil unless url

      response = http.request(url, open_timeout: timeout, read_timeout: timeout)
      return nil unless response && response.code.to_i == 200

      { path: path, body: response.body.to_s }
    end

    def soft?(response, baseline, path)
      return false unless baseline
      return false unless response && response.code.to_i == 200

      body = response.body.to_s
      return true if body == baseline[:body]
      return true if body.bytesize == baseline[:body].bytesize
      return true if baseline[:body].include?(baseline[:path]) &&
                     baseline[:body].gsub(baseline[:path], path) == body

      false
    end
  end
end
