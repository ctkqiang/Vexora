# frozen_string_literal: true

require "json"
require "time"
require "uri"

require "Vexora/http"

module Vexora
  module Rdap
    # Queries the RDAP bootstrap service for a domain or IP and reports the
    # registration lifecycle, statuses, registrar and nameservers.
    class Scanner
      MITRE = ["T1596", "T1596.002"].freeze
      ENDPOINT = "https://rdap.org"
      IPV4 = /\A\d{1,3}(?:\.\d{1,3}){3}\z/.freeze
      IPV6 = /\A(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\z/.freeze
      EXPIRING_SOON = 30 * 24 * 60 * 60
      EXPIRING_LATER = 90 * 24 * 60 * 60

      def initialize(target, http: Vexora::HTTP, timeout: 10, now: Time.now)
        @target = target.to_s.strip
        @http = http
        @timeout = timeout
        @now = now
      end

      def scan
        query = query_for(@target)
        return { target: @target, error: "Could not parse target" } unless query

        response, final_url = @http.fetch(
          "#{ENDPOINT}/#{query[:type]}/#{URI.encode_www_form_component(query[:value])}"
        )
        return { target: @target, error: "Failed to query RDAP" } unless response

        status = response.code.to_i
        return { target: @target, error: "RDAP returned HTTP #{status}" } unless status == 200

        parsed = JSON.parse(response.body.to_s)
        result = query[:type] == "ip" ? describe_ip(parsed, query[:value]) : describe_domain(parsed, query[:value])
        result[:rdap_url] = final_url
        result
      rescue JSON::ParserError
        { target: @target, error: "Invalid RDAP response" }
      end

      private

      def query_for(target)
        return nil if target.empty?

        host = Vexora::HTTP.host(target)
        return nil if host.to_s.empty?

        type = host.match?(IPV4) || host.match?(IPV6) ? "ip" : "domain"
        { type: type, value: host.downcase }
      end

      def describe_domain(parsed, fallback)
        events = event_map(parsed)
        statuses = Array(parsed["status"]).map(&:to_s)
        expires = parse_time(events["expiration"])

        {
          target: @target,
          type: "domain",
          domain: parsed["ldhName"] || parsed["unicodeName"] || fallback,
          handle: parsed["handle"],
          registrar: registrar_name(parsed),
          statuses: statuses,
          events: events,
          nameservers: nameservers(parsed),
          expires_at: format_time(expires),
          findings: domain_findings(statuses, expires),
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def describe_ip(parsed, fallback)
        {
          target: @target,
          type: "ip",
          ip: fallback,
          network: parsed["name"],
          handle: parsed["handle"],
          start_address: parsed["startAddress"],
          end_address: parsed["endAddress"],
          country: parsed["country"],
          ip_version: parsed["ipVersion"],
          statuses: Array(parsed["status"]).map(&:to_s),
          organization: organization_name(parsed),
          findings: [],
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def event_map(parsed)
        Array(parsed["events"]).each_with_object({}) do |event, acc|
          action = event["eventAction"].to_s
          date = event["eventDate"]
          acc[action] = date if !action.empty? && date
        end
      end

      def nameservers(parsed)
        Array(parsed["nameservers"]).map { |server| server["ldhName"] || server["unicodeName"] }.compact
                                    .map(&:to_s).uniq
      end

      def registrar_name(parsed)
        entity = Array(parsed["entities"]).find do |entry|
          Array(entry["roles"]).any? { |role| role.to_s.casecmp("registrar").zero? }
        end

        entity_name(entity)
      end

      def organization_name(parsed)
        entities = Array(parsed["entities"])
        entity = entities.find do |entry|
          Array(entry["roles"]).any? { |role| role.to_s.match?(/registrant|administrative|technical/i) }
        end
        entity ||= entities.first

        entity_name(entity)
      end

      def entity_name(entity)
        return nil unless entity

        vcard = entity["vcardArray"]
        return nil unless vcard.is_a?(Array)

        fn = Array(vcard[1]).find { |field| field.is_a?(Array) && field[0].to_s == "fn" }
        fn && fn[3]
      end

      def domain_findings(statuses, expires)
        findings = []

        if expires && expires < @now
          findings << finding("domain_expired", "high", "Domain registration has expired")
        elsif expires && expires < @now + EXPIRING_SOON
          findings << finding("domain_expiring_soon", "medium", "Domain registration expires within 30 days")
        elsif expires && expires < @now + EXPIRING_LATER
          findings << finding("domain_expiring_soon", "low", "Domain registration expires within 90 days")
        end

        if statuses.any? { |status| status.match?(/pending delete/i) }
          findings << finding("domain_pending_delete", "high", "Domain is pending delete")
        elsif statuses.any? { |status| status.match?(/hold/i) }
          findings << finding("domain_on_hold", "medium", "Domain is on hold")
        end

        findings
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "rdap",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end

      def parse_time(value)
        return nil if value.to_s.strip.empty?

        Time.parse(value.to_s)
      rescue ArgumentError
        nil
      end

      def format_time(time)
        time&.utc&.strftime("%Y-%m-%dT%H:%M:%SZ")
      end
    end
  end
end
