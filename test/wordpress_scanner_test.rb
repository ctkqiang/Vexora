# frozen_string_literal: true

require "json"

require_relative "test_helper"

class WordpressScannerTest < Minitest::Test
  def scanner(url, **options)
    Vexora::Wordpress::Scanner.new(url, **options)
  end

  def test_fingerprints_wordpress_and_enumerates_surfaces
    routes = {
      "/" => {
        body: <<~HTML
          <html><head>
            <meta name="generator" content="WordPress 6.4.2" />
            <link rel="https://api.w.org/" href="https://example.com/wp-json/" />
          </head><body>
            <script src="/wp-content/themes/twentytwentyfour/app.js"></script>
            <img src="/wp-content/plugins/contact-form-7/logo.png" />
          </body></html>
        HTML
      },
      "/wp-json/" => { body: JSON.generate("namespaces" => ["wp/v2"]) },
      "/wp-json/wp/v2/users" => {
        body: JSON.generate([{ "id" => 1, "name" => "admin", "slug" => "admin" }])
      },
      "/xmlrpc.php" => { status: 405, body: "XML-RPC server accepts POST requests only." },
      "/readme.html" => { body: "<h1>WordPress</h1><br /> Version 6.4.2" },
      "/wp-login.php" => { body: "login" },
      "/?author=1" => { status: 301, headers: { "Location" => "/author/admin/" }, body: "" }
    }

    FakeServer.serve(routes) do |server|
      result = scanner(server.url).scan
      types = result[:findings].map { |finding| finding[:type] }

      assert result[:wordpress]
      assert_equal "6.4.2", result[:version]
      assert_equal ["twentytwentyfour"], result[:themes]
      assert_equal ["contact-form-7"], result[:plugins]
      assert_equal ["wp/v2"], result[:rest_namespaces]
      assert_equal(["admin"], result[:users].map { |user| user[:slug] })
      assert_equal 200, result[:endpoints][:rest]
      assert_equal 405, result[:endpoints][:xmlrpc]
      assert_includes types, "wordpress_detected"
      assert_includes types, "wordpress_version"
      assert_includes types, "wordpress_readme_exposed"
      assert_includes types, "wordpress_rest_user_enumeration"
      assert_includes types, "wordpress_author_enumeration"
      assert_includes types, "wordpress_xmlrpc_enabled"
    end
  end

  def test_reports_a_site_without_wordpress
    FakeServer.serve("/" => { body: "<html><body>static</body></html>" }) do |server|
      result = scanner(server.url).scan

      refute result[:wordpress]
      assert_empty result[:findings]
      assert_empty result[:plugins]
    end
  end
end
