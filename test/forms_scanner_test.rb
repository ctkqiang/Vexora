# frozen_string_literal: true

require_relative "test_helper"

class FormsScannerTest < Minitest::Test
  def scanner
    Vexora::Forms::Scanner.new("https://example.com")
  end

  def analyze(html)
    scanner.send(:analyze, nil, [{ url: "https://example.com/", content: html }])
  end

  def test_flags_weak_form
    html = '<form method="post" action="http://example.com/login">' \
           '<input type="password" name="password"></form>'

    types = analyze(html)[:findings].map { |finding| finding[:type] }

    assert_includes types, "form_without_csrf"
    assert_includes types, "password_autocomplete"
    assert_includes types, "insecure_form_action"
  end

  def test_hardened_form_is_clean
    html = '<form method="post" action="/login">' \
           '<input type="hidden" name="csrf_token" value="abc">' \
           '<input type="password" name="password" autocomplete="off"></form>'

    assert_empty analyze(html)[:findings]
  end

  def test_counts_forms
    html = "<form action=\"/a\"></form><form action=\"/b\"></form>"

    assert_equal 2, analyze(html)[:forms]
  end
end
