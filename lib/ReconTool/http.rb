# frozen_string_literal: true

require "net/http"
require "uri"

module ReconTool
  # Shared HTTP helpers used by the scanner modules.
  module HTTP
    USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " \
                 "AppleWebKit/537.36 (KHTML, like Gecko) " \
                 "Chrome/158.0.0.0 Safari/537.36"

    SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/i.freeze

    module_function

    def normalize(url)
      value = url.to_s
      value.start_with?("http://", "https://") ? value : "https://#{value}"
    end

    def host(url)
      URI.parse(normalize(url)).host || url.to_s
    rescue URI::Error
      url.to_s
    end

    # Returns [response, final_url] following redirects, or nil on failure.
    def fetch(url_str, max_redirects: 5)
      fetch_with_limit(url_str, max_redirects)
    end

    # Returns the response body as a UTF-8 string, or nil on failure.
    def fetch_text(url_str, max_redirects: 5)
      response, = fetch(url_str, max_redirects: max_redirects)
      response && response.body.to_s.force_encoding("UTF-8")
    end

    # Performs a single request without following redirects. Returns the
    # Net::HTTPResponse, or nil on failure.
    def request(url_str, method: :get, headers: {}, body: nil, open_timeout: 10, read_timeout: 15)
      uri = URI.parse(url_str)

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = open_timeout
      http.read_timeout = read_timeout

      request_class = Net::HTTP.const_get(method.to_s.capitalize)
      req = request_class.new(uri.request_uri)
      req["User-Agent"] = USER_AGENT
      headers.each { |name, value| req[name] = value }
      req.body = body if body

      http.request(req)
    rescue StandardError => e
      warn "HTTP #{method.to_s.upcase} failed for #{url_str} : #{e.message}"
      nil
    end

    def fetch_with_limit(url_str, limit)
      if limit.zero?
        warn "Too many redirects for #{url_str}"
        return nil
      end

      uri = URI.parse(url_str)

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = 10
      http.read_timeout = 15

      req = Net::HTTP::Get.new(uri.request_uri)
      req["User-Agent"] = USER_AGENT

      response = http.request(req)

      case response
      when Net::HTTPSuccess
        [response, url_str]
      when Net::HTTPRedirection
        location = response["location"]
        return nil unless location

        fetch_with_limit(URI.join(url_str, location).to_s, limit - 1)
      else
        warn "HTTP request error #{response.code} for #{url_str}"
        nil
      end
    rescue StandardError => e
      warn "HTTP request failed for #{url_str} : #{e.message}"
      nil
    end

    def extract_script_urls(html, base_url)
      base = URI.parse(base_url)

      html.to_s.scan(SCRIPT_SRC).flatten.map { |src| src.to_s.strip }.map do |src|
        next nil if src.empty? || src.start_with?("data:", "javascript:", "//#")

        begin
          uri = URI.join(base_url, src)
        rescue URI::Error
          next nil
        end

        next nil unless uri.host == base.host

        uri.to_s
      end.compact.uniq
    end

    def fetch_scripts(html, base_url, max_scripts: 25, max_redirects: 5)
      extract_script_urls(html, base_url).first(max_scripts).map do |script_url|
        response, final_url = fetch(script_url, max_redirects: max_redirects)
        next nil unless response

        { url: final_url, content: response.body.to_s.force_encoding("UTF-8") }
      end.compact
    end

    def line_number(content, offset)
      content.to_s[0...offset].count("\n") + 1
    end

    def same_origin?(url, base_url)
      URI.parse(url).host == URI.parse(base_url).host
    rescue URI::Error
      false
    end

    def join(base_url, path)
      URI.join(base_url, path).to_s
    rescue URI::Error
      nil
    end
  end
end
