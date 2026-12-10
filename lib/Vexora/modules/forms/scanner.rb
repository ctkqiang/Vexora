# frozen_string_literal: true

require "Vexora/page_scanner"

module Vexora
  module Forms
    # Inventories HTML forms and flags common weaknesses.
    class Scanner < Vexora::PageScanner
      MITRE = ["T1592.002"].freeze

      FORM = %r{<form\b([^>]*)>(.*?)</form>}mi.freeze
      ATTRIBUTE = /([\w-]+)\s*=\s*["']([^"']*)["']/.freeze
      INPUT = /<input\b([^>]*)>/i.freeze
      CSRF_NAME = /csrf|token|authenticity/i.freeze

      def analyze(_response, resources)
        forms = resources.flat_map { |resource| forms_for(resource) }

        {
          url: @url,
          forms: forms.size,
          findings: forms.flat_map { |form| form[:findings] }
        }
      end

      private

      def forms_for(resource)
        resource[:content].scan(FORM).map do |raw_attributes, inner|
          describe_form(raw_attributes, inner, resource[:url])
        end
      end

      def describe_form(raw_attributes, inner, source)
        attributes = attributes_of(raw_attributes)
        inputs = inner.scan(INPUT).flatten.map { |raw| attributes_of(raw) }
        method = attributes["method"].to_s.downcase

        {
          action: attributes["action"],
          method: method.empty? ? "get" : method,
          inputs: inputs.size,
          source: source,
          findings: form_findings(attributes, inputs, method)
        }
      end

      def form_findings(attributes, inputs, method)
        findings = []

        if %w[post put patch].include?(method) && !csrf_present?(inputs)
          findings << finding("form_without_csrf", "low", "State-changing form has no CSRF token field")
        end

        if password_without_autocomplete?(inputs)
          findings << finding("password_autocomplete", "low", "Password field does not disable autocomplete")
        end

        action = attributes["action"].to_s
        if action.start_with?("http://")
          findings << finding("insecure_form_action", "medium", "Form submits to a plain HTTP endpoint")
        end

        findings
      end

      def csrf_present?(inputs)
        inputs.any? { |input| input["name"].to_s.match?(CSRF_NAME) }
      end

      def password_without_autocomplete?(inputs)
        inputs.any? do |input|
          input["type"].to_s.casecmp("password").zero? &&
            input["autocomplete"].to_s.casecmp("off").nonzero?
        end
      end

      def attributes_of(raw)
        raw.to_s.scan(ATTRIBUTE).each_with_object({}) do |(name, value), acc|
          acc[name.to_s.downcase] = value
        end
      end

      def finding(type, severity, description)
        {
          type: type,
          category: "forms",
          severity: severity,
          description: description,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
