# frozen_string_literal: true

require_relative "test_helper"

class GitlabCiScannerTest < Minitest::Test
  CI = <<~YAML
    stages:
      - build
      - deploy

    variables:
      DOCKER_DRIVER: overlay2

    build-job:
      stage: build
      script:
        - echo "$CI_COMMIT_SHA"
        - docker login -u "$CI_REGISTRY_USER"

    deploy-prod:
      stage: deploy
      environment: production
      script:
        - ./deploy.sh
  YAML

  def scanner(url, **options)
    Vexora::GitlabCi::Scanner.new(url, **options)
  end

  def test_reports_an_exposed_ci_config
    FakeServer.serve("/.gitlab-ci.yml" => { body: CI }) do |server|
      result = scanner(server.url).scan

      assert result[:exposed]
      finding = result[:findings].first
      assert_equal "gitlab_ci_exposed", finding[:type]
      assert finding[:parsed]
      assert_includes finding[:jobs], "build-job"
      assert_includes finding[:jobs], "deploy-prod"
      refute_includes finding[:jobs], "stages"
      assert_equal %w[build deploy], finding[:stages]
      assert_equal ["deploy-prod"], finding[:deploy_jobs]
      assert_includes finding[:variables], "CI_COMMIT_SHA"
      assert_includes finding[:variables], "CI_REGISTRY_USER"
    end
  end

  def test_an_html_page_is_not_reported
    FakeServer.serve("/.gitlab-ci.yml" => { body: "<html>404</html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:exposed]
      assert_empty result[:findings]
    end
  end
end
