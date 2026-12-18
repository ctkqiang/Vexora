# frozen_string_literal: true

# POC scanner used for testing for exposed secrets / credentials in a web
# target (white box testing). Fetches the target page, follows same-origin
# linked scripts, and matches a curated set of secret signatures. Matched
# values are returned verbatim unless redaction is explicitly requested.

require "net/http"
require "uri"

require "Vexora/mitre"

module Vexora
  module Secrets
    class Scanner
      # Each signature flags one class of exposed secret. `group` is the capture
      # group holding the secret value (0 = the whole match). `confidence` is a
      # coarse triage hint: high (structured, very unlikely to be a false
      # positive), medium (structured but occasionally generic), low (heuristic).
      # `mitre` lists the ATT&CK techniques the exposure maps to (see Mitre).
      SIGNATURES = [
        {
          type: "aws_access_key_id",
          category: "cloud",
          confidence: "high",
          description: "AWS Access Key ID",
          mitre: ["T1552.001", "T1078.004"],
          pattern: /\b(AKIA[0-9A-Z]{16})\b/,
          group: 1
        },
        {
          type: "aws_secret_access_key",
          category: "cloud",
          confidence: "high",
          description: "AWS Secret Access Key",
          mitre: ["T1552.001", "T1078.004"],
          pattern: %r{aws_secret_access_key\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']}i,
          group: 1
        },
        {
          type: "google_api_key",
          category: "cloud",
          confidence: "high",
          description: "Google API key",
          mitre: ["T1528", "T1078.004"],
          pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/,
          group: 1
        },
        {
          type: "google_oauth_client_id",
          category: "cloud",
          confidence: "medium",
          description: "Google OAuth client ID",
          mitre: ["T1528", "T1592.002"],
          pattern: /\b([0-9]{10,}-[0-9a-z_]{32}\.apps\.googleusercontent\.com)\b/,
          group: 1
        },

        {
          type: "github_token",
          category: "vcs",
          confidence: "high",
          description: "GitHub personal access / OAuth token",
          mitre: %w[T1528 T1078],
          pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/,
          group: 1
        },
        {
          type: "github_fine_grained_token",
          category: "vcs",
          confidence: "high",
          description: "GitHub fine-grained personal access token",
          mitre: %w[T1528 T1078],
          pattern: /\b(github_pat_[A-Za-z0-9_]{22,255})\b/,
          group: 1
        },
        {
          type: "gitlab_token",
          category: "vcs",
          confidence: "high",
          description: "GitLab personal access token",
          mitre: %w[T1528 T1078],
          pattern: /\b(glpat-[A-Za-z0-9\-_]{20,})\b/,
          group: 1
        },

        {
          type: "slack_token",
          category: "chat",
          confidence: "high",
          description: "Slack API token",
          mitre: %w[T1528 T1078],
          pattern: /\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b/,
          group: 1
        },
        {
          type: "slack_webhook",
          category: "chat",
          confidence: "high",
          description: "Slack incoming webhook URL",
          mitre: ["T1528"],
          pattern: %r{(https://hooks\.slack\.com/services/[A-Za-z0-9_/-]+)},
          group: 1
        },

        {
          type: "stripe_key",
          category: "payment",
          confidence: "high",
          description: "Stripe secret / publishable / restricted key",
          mitre: %w[T1528 T1078],
          pattern: /\b((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/,
          group: 1
        },
        {
          type: "square_access_token",
          category: "payment",
          confidence: "high",
          description: "Square access token",
          mitre: %w[T1528 T1078],
          pattern: /\b(sq0atp-[0-9A-Za-z\-_]{22})\b/,
          group: 1
        },

        {
          type: "sendgrid_api_key",
          category: "saas",
          confidence: "high",
          description: "SendGrid API key",
          mitre: ["T1528"],
          pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/,
          group: 1
        },
        {
          type: "mailgun_api_key",
          category: "saas",
          confidence: "medium",
          description: "Mailgun API key",
          mitre: ["T1528"],
          pattern: /\b(key-[0-9a-f]{32})\b/,
          group: 1
        },
        {
          type: "mailchimp_api_key",
          category: "saas",
          confidence: "high",
          description: "Mailchimp API key",
          mitre: ["T1528"],
          pattern: /\b([0-9a-f]{32}-us[0-9]{1,2})\b/,
          group: 1
        },
        {
          type: "twilio_api_key",
          category: "saas",
          confidence: "medium",
          description: "Twilio API key SID",
          mitre: ["T1528"],
          pattern: /\b(SK[0-9a-fA-F]{32})\b/,
          group: 1
        },

        {
          type: "datadog_client_token",
          category: "observability",
          confidence: "high",
          description: "Datadog client token",
          mitre: ["T1528", "T1592.002"],
          pattern: /client[_-]?token\s*[:=]\s*["']([a-zA-Z0-9]{32})["']/i,
          group: 1
        },
        {
          type: "datadog_app_key",
          category: "observability",
          confidence: "high",
          description: "Datadog application key",
          mitre: %w[T1528 T1078],
          pattern: /(?:app|application)[_-]?key\s*[:=]\s*["']([a-f0-9]{40})["']/i,
          group: 1
        },

        {
          type: "json_web_token",
          category: "auth",
          confidence: "medium",
          description: "JSON Web Token (JWT)",
          mitre: ["T1528"],
          pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/,
          group: 1
        },
        {
          type: "private_key_block",
          category: "auth",
          confidence: "high",
          description: "Embedded private key block",
          mitre: ["T1552.004"],
          pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
          group: 0
        },
        {
          type: "basic_auth_url",
          category: "auth",
          confidence: "medium",
          description: "Credentials embedded in a URL",
          mitre: ["T1552.001"],
          pattern: %r{[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@}i,
          group: 0
        },
        {
          type: "generic_secret_assignment",
          category: "auth",
          confidence: "low",
          description: "Generic hardcoded secret assignment (api_key/secret/token/password)",
          mitre: ["T1552.001"],
          pattern: %r{
            (?:api[_-]?key|apikey|secret|token|password|passwd|pwd
              |access[_-]?token|auth[_-]?token|private[_-]?key)
            \s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']
          }ix,
          group: 1
        }
      ].freeze

      SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/i.freeze

      def initialize(url, max_redirects: 5, max_scripts: 25, scan_scripts: true, redact: false)
        @url = normalize_url(url)
        @max_redirects = max_redirects
        @max_scripts = max_scripts
        @scan_scripts = scan_scripts
        @redact = redact
      end

      def scan
        response, final_url = fetch(@url)

        return { url: @url, error: "Failed to retrieve page" } unless response

        body = response.body.to_s.force_encoding("UTF-8")
        resources = [{ url: final_url, content: body }]

        resources.concat(fetch_scripts(body, final_url)) if @scan_scripts

        findings = collect_findings(resources)

        {
          url: @url,
          status_code: response.code.to_i,
          secrets_found: !findings.empty?,
          scanned_sources: resources.map { |resource| resource[:url] },
          summary: summarize(findings),
          findings: findings
        }
      end

      private

      def normalize_url(url)
        url.start_with?("http://", "https://") ? url : "https://#{url}"
      end

      # Returns [response, final_url] (final_url reflects any redirects).
      def fetch(url_str, limit = @max_redirects)
        if limit.zero?
          warn "Too many redirects for #{url_str}"
          return nil
        end

        uri = URI.parse(url_str)

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (uri.scheme == "https")
        http.open_timeout = 10
        http.read_timeout = 15

        request = Net::HTTP::Get.new(uri.request_uri)
        request["User-Agent"] =
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " \
          "AppleWebKit/537.36 (KHTML, like Gecko) " \
          "Chrome/158.0.0.0 Safari/537.36"

        response = http.request(request)

        case response
        when Net::HTTPSuccess
          [response, url_str]
        when Net::HTTPRedirection
          location = response["location"]
          next_url = URI.join(url_str, location).to_s

          fetch(next_url, limit - 1)
        else
          warn "HTTP request error #{response.code} for #{url_str}"
          nil
        end
      rescue StandardError => e
        warn "HTTP request failed for #{url_str} : #{e.message}"
        nil
      end

      # Resolves same-origin <script src="..."> references and fetches each one.
      def fetch_scripts(html, base_url)
        extract_script_urls(html, base_url).first(@max_scripts).map do |script_url|
          response, final_url = fetch(script_url)
          next nil unless response

          { url: final_url, content: response.body.to_s.force_encoding("UTF-8") }
        end.compact
      end

      def extract_script_urls(html, base_url)
        base = URI.parse(base_url)

        html.scan(SCRIPT_SRC).flatten.map { |src| src.to_s.strip }.map do |src|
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

      def collect_findings(resources)
        findings = {}

        resources.each do |resource|
          SIGNATURES.each do |signature|
            each_match(resource[:content], signature[:pattern]).each do |match|
              value = secret_value(match, signature[:group])
              next if value.nil? || value.empty?

              key = [signature[:type], value]
              entry = findings[key] ||= {
                type: signature[:type],
                category: signature[:category],
                confidence: signature[:confidence],
                description: signature[:description],
                mitre: Vexora::Mitre.techniques(signature[:mitre]),
                value: @redact ? redact(value) : value,
                occurrences: []
              }

              entry[:occurrences] << {
                source: resource[:url],
                line: line_number(resource[:content], match.begin(0))
              }
            end
          end
        end

        findings.values.sort_by { |entry| [entry[:category], entry[:type], entry[:value]] }
      end

      # Yields each regex match with its offset so callers can report line numbers.
      def each_match(content, pattern)
        content.to_enum(:scan, pattern).map { Regexp.last_match }
      end

      def secret_value(match, group)
        group.zero? ? match[0] : match[group]
      end

      def line_number(content, offset)
        content[0...offset].count("\n") + 1
      end

      def redact(value)
        secret = value.to_s
        return secret if secret.empty?
        return "*" * secret.length if secret.length <= 8

        "#{secret[0, 4]}#{"*" * (secret.length - 6)}#{secret[-2, 2]}"
      end

      def summarize(findings)
        by_type = Hash.new(0)
        by_category = Hash.new(0)

        findings.each do |finding|
          by_type[finding[:type]] += 1
          by_category[finding[:category]] += 1
        end

        {
          total: findings.size,
          by_type: by_type,
          by_category: by_category
        }
      end
    end
  end
end
