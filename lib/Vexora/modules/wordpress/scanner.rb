# frozen_string_literal: true

require "json"

require "Vexora/http"

module Vexora
  module Wordpress
    # Fingerprints WordPress from the page, inventories assets and probes the
    # common unauthenticated surfaces (REST API, XML-RPC, readme, authors).
    class Scanner
      MITRE = ["T1592.002", "T1596"].freeze
      GENERATOR = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s*([0-9.]+)?/i.freeze
      THEME = %r{/wp-content/themes/([a-zA-Z0-9_-]+)}i.freeze
      PLUGIN = %r{/wp-content/plugins/([a-zA-Z0-9_-]+)}i.freeze
      REST_LINK = /<link[^>]+rel=["']https:\/\/api\.w\.org\/["'][^>]*>/i.freeze
      AUTHOR_PATH = %r{/author/([a-zA-Z0-9_-]+)/?}i.freeze
      README_VERSION = /Version\s+([0-9][0-9.]*)/i.freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10, max_redirects: 5)
        @url = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
        @max_redirects = max_redirects
      end

      def scan
        response, final_url = @http.fetch(@url, max_redirects: @max_redirects)
        return { url: @url, error: "Failed to retrieve page" } unless response

        body = response.body.to_s.dup.force_encoding("UTF-8")
        homepage = analyze_homepage(body)
        probes = probe_surfaces
        findings = build_findings(homepage, probes)

        {
          url: @url,
          status_code: response.code.to_i,
          final_url: final_url,
          wordpress: homepage[:wordpress] || probes[:rest][:wordpress],
          version: homepage[:version] || probes[:readme][:version],
          themes: homepage[:themes],
          plugins: homepage[:plugins],
          rest_namespaces: probes[:rest][:namespaces],
          users: probes[:users][:users],
          endpoints: probes.transform_values { |probe| probe[:status] },
          findings: findings,
          summary: summarize(findings)
        }
      end

      private

      def analyze_homepage(body)
        {
          wordpress: body.match?(GENERATOR) || body.match?(THEME) || body.match?(PLUGIN) || body.match?(REST_LINK),
          version: body[GENERATOR, 1],
          themes: body.scan(THEME).flatten.uniq.sort,
          plugins: body.scan(PLUGIN).flatten.uniq.sort
        }
      end

      def probe_surfaces
        {
          rest: probe_rest,
          users: probe_users,
          xmlrpc: probe_xmlrpc,
          readme: probe_readme,
          login: probe_login,
          author: probe_author
        }
      end

      def probe_rest
        status, body = get("/wp-json/")
        parsed = parse_json(body)

        {
          status: status,
          wordpress: !parsed.nil?,
          namespaces: parsed.is_a?(Hash) ? Array(parsed["namespaces"]) : []
        }
      end

      def probe_users
        status, body = get("/wp-json/wp/v2/users")
        parsed = parse_json(body)
        return { status: status, users: [] } unless status == 200 && parsed.is_a?(Array)

        users = parsed.map do |user|
          next unless user.is_a?(Hash)

          { id: user["id"], name: user["name"], slug: user["slug"] }
        end.compact

        { status: status, users: users }
      end

      def probe_xmlrpc
        status, body = get("/xmlrpc.php")
        enabled = body.to_s.include?("XML-RPC server accepts POST requests only") ||
                  (status == 405 && body.to_s.match?(/XML-RPC/i))
        { status: status, enabled: enabled }
      end

      def probe_readme
        status, body = get("/readme.html")
        version = status == 200 ? body.to_s[README_VERSION, 1] : nil
        { status: status, exposed: status == 200, version: version }
      end

      def probe_login
        status, _body = get("/wp-login.php")
        { status: status, exposed: status == 200 }
      end

      def probe_author
        response = @http.request(
          Vexora::HTTP.join(@url, "/?author=1"),
          open_timeout: @timeout,
          read_timeout: @timeout
        )
        return { status: nil, username: nil } unless response

        location = response["location"].to_s
        username = location[AUTHOR_PATH, 1]
        { status: response.code.to_i, username: username, location: location.empty? ? nil : location }
      end

      def get(path)
        target = Vexora::HTTP.join(@url, path)
        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return [nil, nil] unless response

        [response.code.to_i, response.body.to_s]
      end

      def parse_json(body)
        return nil if body.to_s.empty?

        JSON.parse(body)
      rescue JSON::ParserError
        nil
      end

      def build_findings(homepage, probes)
        findings = []

        if homepage[:wordpress]
          findings << finding("wordpress_detected", "low", "WordPress was detected on the target")
        end

        if homepage[:version]
          findings << finding("wordpress_version", "low", "WordPress version #{homepage[:version]} is disclosed")
        end

        if probes[:readme][:exposed]
          findings << finding("wordpress_readme_exposed", "low",
                              "readme.html is exposed and discloses version information")
        end

        unless probes[:users][:users].empty?
          findings << finding("wordpress_rest_user_enumeration", "medium",
                              "The WordPress REST API exposes user accounts")
        end

        if probes[:author][:username]
          findings << finding("wordpress_author_enumeration", "medium",
                              "Author archives expose the '#{probes[:author][:username]}' username")
        end

        if probes[:xmlrpc][:enabled]
          findings << finding("wordpress_xmlrpc_enabled", "medium",
                              "XML-RPC is enabled (brute-force and pingback surface)")
        end

        findings
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "wordpress",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def summarize(findings)
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        { total: findings.size, by_severity: by_severity }
      end
    end
  end
end
