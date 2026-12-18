# frozen_string_literal: true

require "Vexora/modules/keycloak_version/scanner"

module Vexora
  module Modules
    # Keycloak version fingerprint and CVE-2026-18963 exposure check.
    #
    # Passive GET-only check: fingerprints Keycloak, extracts any disclosed
    # version and flags versions in the CVE-2026-18963 advisory ranges. It does
    # not exercise the reset-credentials flow or modify accounts.
    class KeycloakVersion < Vexora::Module
      describe "keycloak_version",
               "Fingerprint Keycloak, extract its version if disclosed, and flag versions " \
               "in the CVE-2026-18963 affected ranges (passive GET-only).",
               author: "哪吒网络安全的钟智强"

      option "TARGET",
             description: "Keycloak base URL (e.g. https://sso.example.com)",
             required: true
      option "REALM",
             description: "Realm used for OIDC discovery",
             default: "master"
      option "TIMEOUT", description: "Per-request timeout in seconds", default: 10

      def run
        Vexora::KeycloakVersion::Scanner.new(
          self["TARGET"],
          realm: self["REALM"].to_s,
          timeout: self["TIMEOUT"].to_i
        ).scan
      end
    end
  end
end
