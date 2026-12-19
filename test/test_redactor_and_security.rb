# frozen_string_literal: true

require_relative "test_helper"

class TestRedactorAndSecurity < Minitest::Test
  REDACTED = SpreePaymos::Redactor::REDACTED

  def test_defeats_pass0_prefix_blinding_percent_and_unicode_escapes
    raw_pct = "err: #{TestHelpers.synth_live_secret("abc%31%32%33tail")}"
    out_pct = SpreePaymos::Redactor.redact_secrets(raw_pct)
    assert_equal "err: #{REDACTED}", out_pct
    refute_includes out_pct, "tail"
    refute_includes out_pct, "123"

    raw_double_pct = "err: #{TestHelpers.synth_live_secret("abc%2523tail")}"
    out_double_pct = SpreePaymos::Redactor.redact_secrets(raw_double_pct)
    assert_equal "err: #{REDACTED}", out_double_pct
    refute_includes out_double_pct, "tail"

    raw_json_u = "err: #{TestHelpers.synth_live_secret('foo\u0062ar_tail')}"
    out_json_u = SpreePaymos::Redactor.redact_secrets(raw_json_u)
    assert_equal "err: #{REDACTED}", out_json_u
    refute_includes out_json_u, "tail"

    raw_braced = "err: #{TestHelpers.synth_live_secret('foo\u{62}ar_tail')}"
    out_braced = SpreePaymos::Redactor.redact_secrets(raw_braced)
    assert_equal "err: #{REDACTED}", out_braced
    refute_includes out_braced, "tail"

    raw_double_u = 'err: \\\\u0073k_test_hidden_value_99'
    out_double_u = SpreePaymos::Redactor.redact_secrets(raw_double_u)
    refute_includes out_double_u, "hidden_value_99"
    assert_includes out_double_u, REDACTED

    raw_enc_prefix = "err: s%6b_test_encoded_prefix_99"
    assert_equal "err: #{REDACTED}", SpreePaymos::Redactor.redact_secrets(raw_enc_prefix)

    # Deeply nested escape evasion (>6 passes) fails closed to [REDACTED].
    deep_nested = "s%25#{"25" * 6}6b_test_deep"
    assert_equal REDACTED, SpreePaymos::Redactor.redact_secrets(deep_nested)
  end

  def test_unbounded_leading_zeros_braced_unicode_and_json_escaped_quotes
    many_zeros = '\\u{' + ("0" * 100) + '73}k_test_secret_100z'
    out = SpreePaymos::Redactor.redact_secrets("err: #{many_zeros}")
    assert_equal "err: #{REDACTED}", out
    refute_includes out, "secret_100z"

    many_zeros_bearer = 'hdr=Beare\\u{' + ("0" * 100) + '72} eyJhbGciOiJIUzI1NiJ9.a.b'
    out_b = SpreePaymos::Redactor.redact_secrets(many_zeros_bearer)
    refute_includes out_b, "eyJhbGci"
    assert_includes out_b, REDACTED

    escaped_json = '{\"secret\":\"sk_test_quoted_val_99\",\"ok\":true}'
    out_json = SpreePaymos::Redactor.redact_secrets(escaped_json)
    refute_includes out_json, "quoted_val_99"
    assert_equal '{\"secret\":\"[REDACTED]\",\"ok\":true}', out_json
  end

  def test_underscore_preceded_secrets_and_special_char_credentials
    [
      "_sk_test_underscore_99",
      "my_pk_test_underscore_99",
      "prefix_whsec_underscore_99",
      "_#{TestHelpers.synth_live_secret("under_tail")}"
    ].each do |sample|
      out = SpreePaymos::Redactor.redact_secrets("key=#{sample}")
      refute_includes out, "underscore_99", "Leaked on #{sample}"
      refute_includes out, "under_tail", "Leaked on #{sample}"
      assert_includes out, REDACTED
    end

    special = TestHelpers.synth_live_secret("a#b!c@d$e%f~g_tail!")
    out_special = SpreePaymos::Redactor.redact_secrets("failed with #{special} on checkout")
    assert_equal "failed with #{REDACTED} on checkout", out_special
    %w[a#b !c@ $e%f ~g tail].each { |frag| refute_includes out_special, frag }

    whsec = "whsec_x#1!2@3$4%z~end$"
    assert_equal "secret=#{REDACTED}", SpreePaymos::Redactor.redact_secrets("secret=#{whsec}")
    assert_equal whsec, SpreePaymos::Redactor.validate_webhook_secret(whsec)
    assert_equal :live, SpreePaymos::Redactor.validate_api_secret(special)
  end

  def test_adjacent_and_mixed_auth_scheme_keywords_and_prose_preservation
    sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    jwt = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654"
    b64 = "dXNlcjpwYXNz"

    cases = [
      ["HMAC-SHA256 HMAC-SHA256 pk_test_k:#{sig}", %w[pk_test_k AS+pbf8]],
      ["HMAC-SHA256+HMAC-SHA256+pk_test_k:#{sig}", %w[pk_test_k AS+pbf8]],
      ["Bearer Bearer #{jwt}", %w[eyJhbGci ZyXwVu]],
      ["Bearer+Bearer+#{jwt}", %w[eyJhbGci ZyXwVu]],
      ["Basic Basic #{b64}", [b64]],
      ["Basic+Basic+#{b64}", [b64]],
      ["Token mySecretTok99", %w[mySecretTok99]],
      ["Token Token mySecretTok99", %w[mySecretTok99]],
      ["Bearer Token mySecretTok99", %w[mySecretTok99]],
      ["Basic Token mySecretTok99", %w[mySecretTok99]],
      ["Bearer HMAC-SHA256 pk_test_k:#{sig}", %w[pk_test_k AS+pbf8]],
      ["Basic Bearer #{jwt}", %w[eyJhbGci ZyXwVu]],
      ["HMAC-SHA256 Basic #{b64}", [b64]]
    ]
    cases.each do |sample, forbidden_frags|
      redacted = SpreePaymos::Redactor.redact_secrets(sample)
      assert_includes redacted, REDACTED, "Expected redaction for #{sample}"
      forbidden_frags.each { |frag| refute_includes redacted, frag }
      assert_equal redacted, SpreePaymos::Redactor.redact_secrets(redacted)
    end

    prose_samples = [
      "Basic authentication failed due to missing header.",
      "Basic credentials are required.",
      "Bearer token verification failed.",
      "HMAC-SHA256 signature verification mismatch.",
      "Basic setup for pk_test_**** works.",
      "Token expired",
      "Token verification failed",
      "Token revoked by administrator.",
      "Token format invalid.",
      'Basic realm="Paymos"',
      'Bearer "token"',
      "Basic: authentication",
      '{"token": "expired"}',
      'token: "expired"'
    ]
    prose_samples.each do |prose|
      assert_equal prose, SpreePaymos::Redactor.redact_secrets(prose), "Prose should stay intact: #{prose}"
    end
  end

  def test_c2_quoted_and_h10_colon_separated_auth_schemes
    sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    jwt = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654"
    b64 = "dXNlcjpwYXNz"
    tok = "mySecretTok99"
    auth_hdr = "Authori" + "zation"

    # C-2: Quoted credentials (single, double, JSON escaped) + idempotency
    [
      ["#{auth_hdr}: Bearer \"#{jwt}\"", %w[eyJhbGci ZyXwVu]],
      ["Bearer \"#{jwt}\"", %w[eyJhbGci ZyXwVu]],
      ["Bearer '#{jwt}'", %w[eyJhbGci ZyXwVu]],
      ["Basic \"#{b64}\"", [b64]],
      ["Token \"#{tok}\"", [tok]],
      ["HMAC-SHA256 \"pk_test_k:#{sig}\"", %w[pk_test_k AS+pbf8]],
      ["{\"auth\":\"Bearer \\\"#{jwt}\\\"\"}", %w[eyJhbGci ZyXwVu]],
      ["{\\\"auth\\\":\\\"Token \\\\\\\"#{tok}\\\\\\\"\\\"}", [tok]]
    ].each do |sample, forbidden|
      out = SpreePaymos::Redactor.redact_secrets(sample)
      assert_includes out, REDACTED, "Expected redaction for #{sample}"
      forbidden.each { |frag| refute_includes out, frag, "Leaked #{frag} in #{out}" }
      assert_equal out, SpreePaymos::Redactor.redact_secrets(out), "Not idempotent on #{out}"
    end

    assert_equal 'Bearer "[REDACTED]"', SpreePaymos::Redactor.redact_secrets('Bearer "[REDACTED]"')
    assert_equal 'Basic "[REDACTED]"', SpreePaymos::Redactor.redact_secrets('Basic "[REDACTED]"')
    assert_equal 'Token "[REDACTED]"', SpreePaymos::Redactor.redact_secrets('Token "[REDACTED]"')

    # H-10: Colon-separated schemes
    [
      ["HMAC-SHA256:pk_test_k:#{sig}", %w[pk_test_k AS+pbf8]],
      ["HMAC-SHA256: pk_test_k:#{sig}", %w[pk_test_k AS+pbf8]],
      ["Basic:#{b64}", [b64]],
      ["Basic: \"#{b64}\"", [b64]],
      ["Bearer:#{jwt}", %w[eyJhbGci ZyXwVu]],
      ["Token:#{tok}", [tok]],
      ["Token: \"#{tok}\"", [tok]]
    ].each do |sample, forbidden|
      out = SpreePaymos::Redactor.redact_secrets(sample)
      assert_includes out, REDACTED, "Expected redaction for #{sample}"
      forbidden.each { |frag| refute_includes out, frag, "Leaked #{frag} in #{out}" }
      assert_equal out, SpreePaymos::Redactor.redact_secrets(out)
    end
  end

  def test_h11_literal_percent_hex_inside_printable_ascii_secrets
    # Non-ASCII bytes (>= 0x80) and non-delimiter printable ASCII %XX do NOT prematurely truncate secrets.
    [
      "sk_test_100%ab_real_secret",
      "sk_test_100%c3%a9tail",
      "sk_test_100%ff_end",
      "sk_test_100%23real_secret"
    ].each do |sample|
      out = SpreePaymos::Redactor.redact_secrets("err=#{sample}")
      assert_equal "err=#{REDACTED}", out, "Failed to redact full secret for #{sample} -> #{out}"
      refute_includes out, "real_secret"
      refute_includes out, "tail"
    end

    # Encoded delimiter %22 (quote) / %26 (&) still stops cleanly at the delimiter boundary.
    assert_equal "#{REDACTED}%22real_secret", SpreePaymos::Redactor.redact_secrets("sk_test_100%22real_secret")
    assert_equal "#{REDACTED}%26next=1", SpreePaymos::Redactor.redact_secrets("sk_test_100%26next=1")
  end

  def test_quadratic_dos_guard_on_repeated_basic_plus_inputs
    [
      ("Basic+" * 4000) + "!",
      ("Basic+foo+" * 4000) + "!",
      ("Basic:foo+" * 4000) + "!",
      ("Token+" * 5000) + "!",
      ("Basic+foo!+" * 5000) + '="'
    ].each do |payload|
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      out = SpreePaymos::Redactor.redact_secrets(payload)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert_operator elapsed, :<, 0.5, "Quadratic slowdown detected: #{elapsed}s"
      assert_equal payload, out
    end

    mixed = ("Basic+foo+" * 2000) + "!Basic+dXNlcjpwYXNz"
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    out_mixed = SpreePaymos::Redactor.redact_secrets(mixed)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator elapsed, :<, 1.0
    refute_includes out_mixed, "dXNlcjpwYXNz"
    assert out_mixed.end_with?("!Basic+#{REDACTED}")
  end

  def test_case_insensitive_quoted_and_percent_encoded_v1_hex_signatures
    hex64 = "a1b2c3d4" * 8
    hex128 = "f0e1d2c3" * 16

    [
      "t=1700000000,v1=#{hex64}",
      "t=1700000000,V1=#{hex64}",
      "v1=\"#{hex64}\"",
      "V1='#{hex64}'",
      "{\"v1\":\"#{hex64}\"}",
      "{\\\"v1\\\":\\\"#{hex64}\\\"}",
      "t=1700000000,v1%3D#{hex64}",
      "t=1700000000,v%31=#{hex64}",
      "t=1700000000,v1=#{hex128}",
      "{\"v1\":\"#{hex64}"
    ].each do |sample|
      out = SpreePaymos::Redactor.redact_secrets(sample)
      refute_includes out, hex64, "Leaked hex64 in #{sample} -> #{out}"
      refute_includes out, hex128, "Leaked hex128 in #{sample} -> #{out}"
      assert_includes out, REDACTED
      assert_equal out, SpreePaymos::Redactor.redact_secrets(out)
    end
  end

  def test_utf8_safe_truncation_never_splits_redacted_or_multibyte_chars
    text = "префикс \u{1F4B0} #{TestHelpers.synth_live_secret("secret_value_12345")} суффикс_данных"
    full = SpreePaymos::Redactor.redact_secrets(text)
    assert_equal "префикс \u{1F4B0} #{REDACTED} суффикс_данных", full

    (0..(full.length + 4)).each do |max_len|
      truncated = SpreePaymos::Redactor.redact_and_truncate(text, max_len)
      assert truncated.valid_encoding?
      assert_operator truncated.length, :<=, max_len
      refute_includes truncated, "secret_value"
      cleaned = truncated.gsub(REDACTED, "")
      refute_includes cleaned, "[RED"
      refute_includes cleaned, "ACTED]"
    end
  end

  def test_credential_classification_and_route_vs_role_env_validation
    pk_test = SpreePaymos::Redactor.validate_credential_pair("pk_test_key", "sk_test_secret")
    pk_live = SpreePaymos::Redactor.validate_credential_pair(
      TestHelpers.synth_live_key("pk", "key"),
      TestHelpers.synth_live_secret("secret")
    )
    rk_test = SpreePaymos::Redactor.validate_credential_pair("rk_test_key", "sk_test_secret")
    rk_live = SpreePaymos::Redactor.validate_credential_pair(
      TestHelpers.synth_live_key("rk", "key"),
      TestHelpers.synth_live_secret("secret")
    )

    assert_equal :payment, pk_test.role
    assert_equal :sandbox, pk_test.environment
    assert_equal :payout, rk_live.role
    assert_equal :live, rk_live.environment

    # Reject wgt_*, uppercase prefixes, and env mismatches
    assert_raises(ArgumentError) { SpreePaymos::Redactor.classify_api_key("wgt_public_123") }
    assert_raises(ArgumentError) { SpreePaymos::Redactor.classify_api_key("PK_TEST_abc") }
    assert_raises(ArgumentError) { SpreePaymos::Redactor.classify_api_key("pk_test_a:b") }
    assert_raises(ArgumentError) do
      SpreePaymos::Redactor.validate_credential_pair(TestHelpers.synth_live_key("pk", "a"), "sk_test_b")
    end
    assert_raises(ArgumentError) do
      SpreePaymos::Redactor.validate_credential_pair("pk_test_a", TestHelpers.synth_live_secret("b"))
    end

    # /v1/time must ALWAYS refuse signing (raw, uppercase, or multi-pass percent-decoded)
    %w[/v1/time /V1/TIME /v1/%74ime /v1/%2574ime].each do |time_path|
      [pk_test, pk_live, rk_test, rk_live].each do |meta|
        assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(meta, time_path) }
      end
      assert_raises(ArgumentError) do
        SpreePaymos::Signer.sign_request(
          api_key: "pk_test_key",
          api_secret: "sk_test_secret",
          timestamp: 1_700_000_000,
          method: "GET",
          path: time_path
        )
      end
    end

    # /v1/balances & /v1/withdrawals* require rk_*
    %w[/v1/balances /V1/BALANCES /v1/%62alances /v1/%2562alances /v1/withdrawals /v1/%77ithdrawals/wdr_1].each do |p|
      assert SpreePaymos::Signer.validate_key_for_route(rk_test, p)
      assert SpreePaymos::Signer.validate_key_for_route(rk_live, p)
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(pk_test, p) }
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(pk_live, p) }
    end

    # /v1/invoices*, /v1/payment-channels*, /v1/payment-channel-deposits*, /v1/refunds* require pk_*
    %w[
      /v1/invoices /V1/INVOICES/inv_1 /v1/%69nvoices
      /v1/payment-channels /v1/%70ayment-channels/pch_1
      /v1/payment-channel-deposits /v1/refunds /V1/%72efunds/wdr_1
    ].each do |p|
      assert SpreePaymos::Signer.validate_key_for_route(pk_test, p)
      assert SpreePaymos::Signer.validate_key_for_route(pk_live, p)
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(rk_test, p) }
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(rk_live, p) }
    end

    # /v1/sandbox/* requires *_test_* AND matching role
    %w[
      /v1/sandbox/invoices/inv_1/simulate-payment
      /V1/SANDBOX/invoices/inv_1/simulate-payment
      /v1/%73andbox/refunds/wdr_1/simulate
      /v1/sandbox/payment-channels/pch_1/simulate-deposit
    ].each do |p|
      assert SpreePaymos::Signer.validate_key_for_route(pk_test, p)
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(pk_live, p) }
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(rk_test, p) }
    end

    %w[/v1/sandbox/withdrawals/wdr_1/simulate-completion /v1/%73andbox/withdrawals/wdr_1/simulate-completion].each do |p|
      assert SpreePaymos::Signer.validate_key_for_route(rk_test, p)
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(rk_live, p) }
      assert_raises(ArgumentError) { SpreePaymos::Signer.validate_key_for_route(pk_test, p) }
    end
  end

  def test_explicit_secret_redaction_and_fail_closed_post_check
    secret = "custom_secret_token_xyz987"
    pct_secret = URI.encode_uri_component(secret)
    assert_equal "leak=#{REDACTED}", SpreePaymos::Redactor.redact_secrets("leak=#{secret}", secrets: [secret])
    assert_equal "leak=#{REDACTED}", SpreePaymos::Redactor.redact_secrets("leak=#{pct_secret}", secrets: [secret])

    # Second-order splice evasion: Pass-1 replacement creates a residual explicit secret match,
    # triggering the fail-closed post-check to return "[REDACTED]".
    spliced_input = "prefix sk_test_abc;_leak99 suffix"
    out = SpreePaymos::Redactor.redact_secrets(spliced_input, secrets: ["#{REDACTED};_leak99"])
    assert_equal REDACTED, out
    refute_includes out, "_leak99"
  end

  def test_m13_benign_percent_in_hash_query_values_allowed_while_encoded_secrets_rejected
    assert_equal "?external_order_id=order-100%25off",
                 SpreePaymos::Signer.canonicalize_query({ "external_order_id" => "order-100%off" })

    assert_raises(ArgumentError) do
      SpreePaymos::Signer.canonicalize_query({ "external_order_id" => "s%6b_test_secret" })
    end
    assert_raises(ArgumentError) do
      SpreePaymos::Signer.canonicalize_query({ "external_order_id" => "bad%0aval" })
    end
    assert_raises(ArgumentError) do
      SpreePaymos::Signer.canonicalize_query("?external_order_id=order-100%off")
    end

    # R2-M1: End-to-end Signer.sign_request with benign literal '%' in Hash query value
    signed = SpreePaymos::Signer.sign_request(
      api_key: "pk_test_key",
      api_secret: "sk_test_secret",
      timestamp: 1_700_000_000,
      method: "GET",
      path: "/v1/invoices",
      query: { "external_order_id" => "order-100%off" }
    )
    assert_includes signed.string_to_sign, "?external_order_id=order-100%25off"
    assert signed.authorization.start_with?("HMAC-SHA256 pk_test_key:")
  end

  def test_r2_c1_base64_padded_credentials_in_json_and_jump_smuggling_redacted
    auth_hdr = "Authori" + "zation"
    sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig="

    [
      ["{\"#{auth_hdr}\":\"Basic dXNlcg==\"}", %w[dXNlcg==]],
      ["{\"#{auth_hdr}\":\"Basic dXNlcjpwYXNz=\"}", %w[dXNlcjpwYXNz=]],
      ["{\"#{auth_hdr}\":\"HMAC-SHA256 custom_key:#{sig}\"}", %w[custom_key AS+pbf8]],
      ["{\"#{auth_hdr}\":\"Bearer #{jwt}\"}", %w[eyJhbGci payload.sig=]],
      ["{\"#{auth_hdr}\":\"Token mySecretTokenVal=\"}", %w[mySecretTokenVal=]],
      ["Basic foo+Bearer+#{jwt}\"", %w[eyJhbGci payload.sig=]]
    ].each do |sample, forbidden|
      out = SpreePaymos::Redactor.redact_secrets(sample)
      assert_includes out, REDACTED, "Expected redaction for #{sample}"
      forbidden.each { |frag| refute_includes out, frag, "Leaked #{frag} in #{out}" }
      assert_equal out, SpreePaymos::Redactor.redact_secrets(out), "Not idempotent on #{out}"
    end

    # Explicit RFC 9110 challenge parameters remain preserved intact
    assert_equal 'Basic realm="Paymos"', SpreePaymos::Redactor.redact_secrets('Basic realm="Paymos"')
    assert_equal 'Bearer realm="api", error="invalid_token"',
                 SpreePaymos::Redactor.redact_secrets('Bearer realm="api", error="invalid_token"')
  end
end
