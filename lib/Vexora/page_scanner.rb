# frozen_string_literal: true

require "Vexora/http"

module Vexora
  # Base class for scanners that fetch a page (and optionally its same-origin
  # scripts) and analyse the response. Subclasses implement #analyze, which
  # receives the Net::HTTP response and the list of fetched resources
  # (`{ url:, content: }`).
  class PageScanner
    def initialize(url, max_redirects: 5, max_scripts: 25, scan_scripts: true, redact: false)
      @url = Vexora::HTTP.normalize(url)
      @max_redirects = max_redirects
      @max_scripts = max_scripts
      @scan_scripts = scan_scripts
      @redact = redact
    end

    def scan
      response, final_url = Vexora::HTTP.fetch(@url, max_redirects: @max_redirects)
      return { url: @url, error: "Failed to retrieve page" } unless response

      resources = [{ url: final_url, content: body_of(response) }]
      resources.concat(scripts_for(resources.first)) if @scan_scripts

      analyze(response, resources)
    end

    protected

    def body_of(response)
      response.body.to_s.dup.force_encoding("UTF-8")
    end

    def scripts_for(page)
      Vexora::HTTP.fetch_scripts(
        page[:content], page[:url], max_scripts: @max_scripts, max_redirects: @max_redirects
      )
    end

    def analyze(_response, _resources)
      raise NotImplementedError, "#{self.class} must implement #analyze"
    end
  end
end
