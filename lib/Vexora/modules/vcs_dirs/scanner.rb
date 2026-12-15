# frozen_string_literal: true

require "Vexora/http"
require "Vexora/soft404"

module Vexora
  module VcsDirs
    # Probes for non-Git version-control metadata that is often left deployed
    # with web applications (.svn, .hg, .bzr, CVS, _darcs). Uses a random-path
    # baseline to suppress soft-404 false positives.
    class Scanner
      MITRE = %w[T1595.003 T1552.001 T1213].freeze

      PATHS = {
        "/.svn/entries" => "svn_repository",
        "/.svn/wc.db" => "svn_repository",
        "/.svn/format" => "svn_repository",
        "/.hg/requires" => "mercurial_repository",
        "/.hg/dirstate" => "mercurial_repository",
        "/.hg/store/requires" => "mercurial_repository",
        "/.bzr/README" => "bazaar_repository",
        "/.bzr/branch-format" => "bazaar_repository",
        "/CVS/Entries" => "cvs_repository",
        "/CVS/Root" => "cvs_repository",
        "/_darcs/prefs/repos" => "darcs_repository",
        "/_darcs/hashed_inventory" => "darcs_repository"
      }.freeze

      EXPOSED_STATUSES = [200].freeze
      PROTECTED_STATUSES = [401, 403].freeze

      def initialize(url, http: Vexora::HTTP, timeout: 10)
        @base = Vexora::HTTP.normalize(url)
        @http = http
        @timeout = timeout
      end

      def scan
        baseline = Vexora::Soft404.baseline(@http, @base, @timeout)
        findings = PATHS.map { |path, vcs| probe(path, vcs, baseline) }.compact
        by_severity = Hash.new(0)
        findings.each { |finding| by_severity[finding[:severity]] += 1 }

        {
          url: @base,
          soft404: !baseline.nil?,
          probed: PATHS.size,
          findings: findings,
          summary: { total: findings.size, by_severity: by_severity },
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      rescue StandardError => e
        { url: @base, error: "VCS metadata probe failed: #{e.message}" }
      end

      private

      def probe(path, vcs, baseline)
        target = Vexora::HTTP.join(@base, path)
        return nil unless target

        response = @http.request(target, open_timeout: @timeout, read_timeout: @timeout)
        return nil unless response

        status = response.code.to_i
        return nil unless EXPOSED_STATUSES.include?(status) || PROTECTED_STATUSES.include?(status)
        return nil if Vexora::Soft404.soft?(response, baseline, path)

        finding(path, vcs, status, response)
      end

      def finding(path, vcs, status, response)
        exposed = EXPOSED_STATUSES.include?(status)
        {
          type: exposed ? "vcs_metadata_exposed" : "vcs_metadata_protected",
          category: "vcs_dirs",
          vcs: vcs,
          severity: exposed ? "high" : "medium",
          path: path,
          status: status,
          bytes: response.body.to_s.bytesize,
          description: if exposed
                         "Exposed #{vcs.tr("_", " ")} metadata at #{path}"
                       else
                         "Version-control metadata exists but is protected at #{path}"
                       end,
          mitre: Vexora::Mitre.techniques(MITRE)
        }
      end
    end
  end
end
