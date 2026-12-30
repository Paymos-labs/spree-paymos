# frozen_string_literal: true

require_relative "test_helper"

class TestWebhookRackApp < Minitest::Test
  SECRET = "whsec_primary_test_secret"
  PREV_SECRET = "whsec_previous_test_secret"
  NOW = 1_700_000_000

  MockPayment = Struct.new(:number, :state, :amount, :currency, :response_code, :paymos_metadata, keyword_init: true) do
    def complete!
      raise "StateMachines::InvalidTransition" if %w[void failed invalid].include?(state)

      self.state = "completed"
    end

    def failure!
      raise "StateMachines::InvalidTransition" if state == "failed"

      self.state = "failed"
    end

    def void!
      self.state = "void"
    end

    def save!
      true
    end
  end

  MockRefund = Struct.new(:transaction_id, :state, :paymos_metadata, keyword_init: true) do
    def save!
      true
    end
  end

  # Streaming IO double that tracks total bytes read so we prove the 1 MiB cap stops reading early.
  class CountingStreamIO
    attr_reader :bytes_read

    def initialize(total_bytes)
      @remaining = total_bytes
      @bytes_read = 0
    end

    def read(length = nil)
      return nil if @remaining <= 0

      chunk_size = length ? [length, @remaining].min : @remaining
      @remaining -= chunk_size
      @bytes_read += chunk_size
      ("x" * chunk_size).b
    end
  end

  def build_env(method: "POST", body: "", headers: {}, content_length: nil, io: nil)
    raw = body.b
    env = {
      "REQUEST_METHOD" => method,
      "PATH_INFO" => "/webhooks/paymos",
      "rack.input" => io || StringIO.new(raw)
    }
    env["CONTENT_LENGTH"] = content_length.nil? ? raw.bytesize.to_s : content_length
    headers.each do |k, v|
      rack_key = k.start_with?("HTTP_") ? k : "HTTP_#{k.upcase.tr("-", "_")}"
      env[rack_key] = v
    end
    env
  end

  def signed_payload(event_hash, secret: SECRET, timestamp: NOW, secondary_secret: nil)
    body = JSON.generate(event_hash)
    sig = SpreePaymos::Webhook.build_signature_header(
      secret: secret,
      timestamp: timestamp,
      raw_body: body,
      secondary_secret: secondary_secret
    )
    [body, sig]
  end

  def assert_problem_response(status, headers, body_parts, expected_status:, expected_code:)
    assert_equal expected_status, status
    assert_equal "application/problem+json; charset=utf-8", headers["content-type"]
    assert_equal "nosniff", headers["x-content-type-options"]
    assert_equal "no-store", headers["cache-control"]
    parsed = JSON.parse(body_parts.join)
    assert_equal expected_status, parsed["status"]
    assert_equal expected_code, parsed["code"]
    assert_equal "https://paymos.io/docs/errors/codes##{expected_code}", parsed["type"]
    refute parsed.key?("error")
    parsed
  end

  def test_non_post_returns_405_with_allow_post_and_rfc9457_headers
    app = SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, clock: -> { NOW })
    status, headers, body = app.call(build_env(method: "GET"))
    assert_problem_response(status, headers, body, expected_status: 405, expected_code: "method_not_allowed")
    assert_equal "POST", headers["allow"]
  end

  def test_bounded_1mib_streaming_cap_and_malformed_content_length
    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      max_body_bytes: 1_048_576,
      clock: -> { NOW }
    )

    # Malformed Content-Length (including CR/LF/NUL per L-18) -> 400
    ["abc", "10\r\n", "10\n", "10\x00", "-5"].each do |bad_cl|
      status, headers, body = app.call(build_env(body: "{}", content_length: bad_cl))
      assert_problem_response(status, headers, body, expected_status: 400, expected_code: "invalid_content_length")
    end

    # Content-Length > 1 MiB -> 413 without even reading rack.input
    huge_io = CountingStreamIO.new(5_000_000)
    status, headers, body = app.call(build_env(content_length: "1048577", io: huge_io))
    assert_problem_response(status, headers, body, expected_status: 413, expected_code: "payload_too_large")
    assert_equal 0, huge_io.bytes_read

    # Streaming chunked body (no Content-Length) > 1 MiB aborts immediately after 1 MiB + 1 byte!
    stream_io = CountingStreamIO.new(10_000_000)
    status, headers, body = app.call(build_env(content_length: "", io: stream_io))
    assert_problem_response(status, headers, body, expected_status: 413, expected_code: "payload_too_large")
    assert_equal 1_048_577, stream_io.bytes_read
  end

  def test_no_secret_presence_oracle_uniform_401_and_rfc9110_header_checks
    event = {
      "event_id" => "evt_oracle_1",
      "event_type" => "invoice.paid",
      "version" => 1,
      "occurred_at" => NOW,
      "data" => { "invoice_id" => "inv_1", "status" => "paid" }
    }
    body, sig = signed_payload(event)

    # H-9: Eager ConfigurationError on invalid static config at boot
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::WebhookRackApp.new(webhook_secret: nil) }
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::WebhookRackApp.new(webhook_secret: "not_a_whsec") }
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, previous_webhook_secret: "bad_prev")
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, tolerance_seconds: -1)
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, tolerance_seconds: 86_401)
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, max_body_bytes: 32)
    end
    # R2-L1: Combined static primary + previous secrets exceeding MAX_WEBHOOK_SECRETS (8 + 1 = 9) fails fast
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(
        webhook_secret: (1..8).map { |idx| "whsec_static_#{idx}" },
        previous_webhook_secret: "whsec_static_9"
      )
    end

    # H-9: Dynamic callable secret resolvers that return nil, invalid secret, or raise
    # MUST return the exact same uniform 401 invalid_signature (zero secret-presence oracle).
    unconfigured_app = SpreePaymos::WebhookRackApp.new(webhook_secret: -> { nil }, clock: -> { NOW })
    bad_secret_app = SpreePaymos::WebhookRackApp.new(webhook_secret: -> { "not_a_whsec" }, clock: -> { NOW })
    raising_secret_app = SpreePaymos::WebhookRackApp.new(webhook_secret: -> { raise "secret store down" }, clock: -> { NOW })
    valid_app = SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, clock: -> { NOW })

    r_unconf = unconfigured_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    r_bad_cfg = bad_secret_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    r_raise_cfg = raising_secret_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    r_missing = valid_app.call(build_env(body: body, headers: {}))
    r_wrong = valid_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => "t=#{NOW},v1=#{"0" * 64}" }))

    # Reject alias header (built dynamically) even if valid header is missing or present!
    alias_header = "HTTP_X_PAYMOS_" + "SIGNATURE"
    r_alias = valid_app.call(build_env(body: body, headers: { alias_header => sig }))
    r_alias_both = valid_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig, alias_header => sig }))

    # Reject duplicate signature header array
    r_dup = valid_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => [sig, sig] }))

    # ALL of these MUST produce the byte-identical uniform 401 RFC 9457 ProblemDetails!
    baseline = r_wrong
    [r_unconf, r_bad_cfg, r_raise_cfg, r_missing, r_wrong, r_alias, r_alias_both, r_dup].each do |resp|
      assert_problem_response(resp[0], resp[1], resp[2], expected_status: 401, expected_code: "invalid_signature")
      assert_equal baseline[2].join, resp[2].join
    end
  end

  def test_tolerance_zero_and_dual_secret_rotation
    event = {
      "event_id" => "evt_rot_1",
      "event_type" => "invoice.paid",
      "version" => 1,
      "occurred_at" => NOW,
      "data" => { "invoice_id" => "inv_rot_1", "status" => "paid", "is_test" => true }
    }

    # tolerance_seconds: 0 accepts exact timestamp match and rejects 1s skew
    zero_tol_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      previous_webhook_secret: PREV_SECRET,
      expected_is_test: true,
      tolerance_seconds: 0,
      clock: -> { NOW }
    )

    body_exact, sig_prev = signed_payload(event, secret: PREV_SECRET, timestamp: NOW)
    status, _, _ = zero_tol_app.call(build_env(body: body_exact, headers: { "X-Webhook-Signature" => sig_prev }))
    assert_equal 200, status

    event_skew = event.merge("event_id" => "evt_rot_2")
    body_skew, sig_skew = signed_payload(event_skew, secret: SECRET, timestamp: NOW - 1)
    status_skew, headers_skew, body_resp = zero_tol_app.call(build_env(body: body_skew, headers: { "X-Webhook-Signature" => sig_skew }))
    assert_problem_response(status_skew, headers_skew, body_resp, expected_status: 401, expected_code: "invalid_signature")
  end

  def test_duplicate_json_keys_rejected_with_400_problem_details
    raw_dup_json = '{"event_id":"evt_dup_k","event_id":"evt_dup_k2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    sig = SpreePaymos::Webhook.build_signature_header(secret: SECRET, timestamp: NOW, raw_body: raw_dup_json)
    app = SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, clock: -> { NOW })

    status, headers, body = app.call(build_env(body: raw_dup_json, headers: { "X-Webhook-Signature" => sig }))
    assert_problem_response(status, headers, body, expected_status: 400, expected_code: "invalid_payload")
  end

  def test_canonical_order_transitions_binding_checks_and_paid_late_additive_only
    payment = MockPayment.new(
      number: "P100",
      state: "checkout",
      amount: BigDecimal("47.00"),
      currency: "USD",
      response_code: "inv_spree_1",
      paymos_metadata: {
        "invoice_id" => "inv_spree_1",
        "external_order_id" => "R100-P100",
        "currency" => "USD",
        "is_test" => true
      }
    )
    refund = MockRefund.new(
      transaction_id: "wdr_ref_1",
      state: "pending",
      paymos_metadata: {
        "withdrawal_id" => "wdr_ref_1",
        "invoice_id" => "inv_spree_1",
        "external_order_id" => "spree-refund-1",
        "is_test" => true
      }
    )

    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      project_id: "prj_1",
      api_key: "pk_test_key",
      clock: -> { NOW },
      payment_finder: ->(inv_id, _ext_id) { inv_id == payment.response_code ? payment : nil },
      refund_finder: ->(wdr_id, _inv_id, _ext_id) { wdr_id == refund.transaction_id ? refund : nil }
    )

    # 1. Binding mismatch (wrong is_test: false for sandbox pk_test_key) MUST NOT complete payment
    bad_env_body, bad_env_sig = signed_payload(
      {
        "event_id" => "evt_bad_env",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_spree_1",
          "project_id" => "prj_1",
          "status" => "paid",
          "is_test" => false,
          "order" => { "external_id" => "R100-P100", "amount" => "47.00", "currency" => "USD" }
        }
      }
    )
    st, hdr, resp = app.call(build_env(body: bad_env_body, headers: { "X-Webhook-Signature" => bad_env_sig }))
    assert_problem_response(st, hdr, resp, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal "checkout", payment.state

    # 1b. A signed paid event for another amount, currency or project MUST NOT complete payment either
    {
      "amount" => { "order" => { "external_id" => "R100-P100", "amount" => "4.70", "currency" => "USD" } },
      "currency" => { "order" => { "external_id" => "R100-P100", "amount" => "47.00", "currency" => "EUR" } },
      "project" => { "project_id" => "prj_other" }
    }.each do |name, change|
      body, sig = signed_payload(
        {
          "event_id" => "evt_bad_#{name}",
          "event_type" => "invoice.paid",
          "version" => 1,
          "occurred_at" => NOW,
          "data" => {
            "invoice_id" => "inv_spree_1",
            "project_id" => "prj_1",
            "status" => "paid",
            "is_test" => true,
            "order" => { "external_id" => "R100-P100", "amount" => "47.00", "currency" => "USD" }
          }.merge(change)
        }
      )
      st, _, resp = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st, name
      assert_equal "binding_mismatch", JSON.parse(resp.join)["action"], name
      assert_equal "checkout", payment.state, name
    end

    # 2. Valid invoice.paid transitions payment -> completed
    paid_body, paid_sig = signed_payload(
      {
        "event_id" => "evt_paid_1",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_spree_1",
          "project_id" => "prj_1",
          "status" => "paid",
          "is_test" => true,
          "order" => { "external_id" => "R100-P100", "amount" => "47.00", "currency" => "USD" },
          "payment" => { "network" => "TRC20", "currency" => "USDT" }
        }
      }
    )
    st, _, resp = app.call(build_env(body: paid_body, headers: { "X-Webhook-Signature" => paid_sig }))
    assert_equal 200, st
    assert_equal "payment_completed", JSON.parse(resp.join)["action"]
    assert_equal "completed", payment.state
    assert_equal "TRC20", payment.paymos_metadata["network"]

    # 3. Duplicate event_id is deduplicated
    st, _, resp = app.call(build_env(body: paid_body, headers: { "X-Webhook-Signature" => paid_sig }))
    assert_equal 200, st
    assert_equal true, JSON.parse(resp.join)["duplicate"]

    # 4. Late invoice.expired on already-completed payment is ignored without mutating state
    exp_body, exp_sig = signed_payload(
      {
        "event_id" => "evt_late_exp",
        "event_type" => "invoice.expired",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_spree_1", "project_id" => "prj_1", "status" => "expired", "is_test" => true }
      }
    )
    st, _, resp = app.call(build_env(body: exp_body, headers: { "X-Webhook-Signature" => exp_sig }))
    assert_equal 200, st
    assert_equal "ignored_terminal_payment", JSON.parse(resp.join)["action"]
    assert_equal "completed", payment.state

    # 5. invoice.paid_late on an expired payment records paid_late_at WITHOUT mutating payment.state
    expired_payment = MockPayment.new(
      number: "P200",
      state: "failed",
      amount: BigDecimal("20.00"),
      currency: "USD",
      response_code: "inv_late_1",
      paymos_metadata: { "invoice_id" => "inv_late_1", "is_test" => true }
    )
    late_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      project_id: "prj_1",
      api_key: "pk_test_key",
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { inv_id == "inv_late_1" ? expired_payment : nil }
    )
    late_body, late_sig = signed_payload(
      {
        "event_id" => "evt_paid_late_1",
        "event_type" => "invoice.paid_late",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_late_1", "project_id" => "prj_1", "is_test" => true, "paid_late_at" => NOW }
      }
    )
    st, _, resp = late_app.call(build_env(body: late_body, headers: { "X-Webhook-Signature" => late_sig }))
    assert_equal 200, st
    assert_equal "paid_late_noted", JSON.parse(resp.join)["action"]
    assert_equal "failed", expired_payment.state
    assert_equal NOW, expired_payment.paymos_metadata["paid_late_at"]

    # 6. Refund delivered via withdrawal.completed updates refund record
    ref_body, ref_sig = signed_payload(
      {
        "event_id" => "evt_ref_done_1",
        "event_type" => "withdrawal.completed",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "withdrawal_id" => "wdr_ref_1",
          "invoice_id" => "inv_spree_1",
          "external_order_id" => "spree-refund-1",
          "type" => "refund",
          "status" => "completed",
          "is_test" => true,
          "project_id" => "prj_1"
        }
      }
    )
    st, _, resp = app.call(build_env(body: ref_body, headers: { "X-Webhook-Signature" => ref_sig }))
    assert_equal 200, st
    assert_equal "refund_completed", JSON.parse(resp.join)["action"]
    assert_equal "completed", refund.state
  end

  def test_webhook_unmarks_on_not_found_and_redacts_internal_handler_errors
    stored_payment = nil
    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      api_key: "pk_test_key",
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { stored_payment && stored_payment.response_code == inv_id ? stored_payment : nil }
    )

    body, sig = signed_payload(
      {
        "event_id" => "evt_race_1",
        "event_type" => "invoice.cancelled",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_race_1", "status" => "cancelled", "is_test" => true }
      }
    )

    # First delivery arrives before DB commit -> payment_not_found returns retryable 503 and unmarks dedup (B9-12)
    st1, hdr1, r1 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    assert_problem_response(st1, hdr1, r1, expected_status: 503, expected_code: "payment_not_found")

    # Second delivery after commit succeeds and voids payment
    stored_payment = MockPayment.new(
      number: "P300",
      state: "pending",
      amount: BigDecimal("15.00"),
      currency: "USD",
      response_code: "inv_race_1",
      paymos_metadata: { "invoice_id" => "inv_race_1", "is_test" => true }
    )
    st2, _, r2 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    assert_equal 200, st2
    assert_equal "payment_voided", JSON.parse(r2.join)["action"]
    assert_equal "void", stored_payment.state

    # B9-12: refund_not_found also unmarks dedup and returns retryable 503 so retry after DB commit succeeds
    stored_refund = nil
    refund_race_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      api_key: "pk_test_key",
      clock: -> { NOW },
      refund_finder: ->(wdr_id, _inv_id, _ext_id) { stored_refund && stored_refund.transaction_id == wdr_id ? stored_refund : nil }
    )
    ref_body, ref_sig = signed_payload(
      {
        "event_id" => "evt_ref_race_1",
        "event_type" => "withdrawal.completed",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "withdrawal_id" => "wdr_race_1",
          "invoice_id" => "inv_race_1",
          "external_order_id" => "spree-refund-race-1",
          "type" => "refund",
          "status" => "completed",
          "is_test" => true
        }
      }
    )
    st_r1, hdr_r1, resp_r1 = refund_race_app.call(build_env(body: ref_body, headers: { "X-Webhook-Signature" => ref_sig }))
    assert_problem_response(st_r1, hdr_r1, resp_r1, expected_status: 503, expected_code: "refund_not_found")

    stored_refund = MockRefund.new(
      transaction_id: "wdr_race_1",
      state: "pending",
      paymos_metadata: {
        "withdrawal_id" => "wdr_race_1",
        "invoice_id" => "inv_race_1",
        "external_order_id" => "spree-refund-race-1",
        "is_test" => true
      }
    )
    st_r2, _, resp_r2 = refund_race_app.call(build_env(body: ref_body, headers: { "X-Webhook-Signature" => ref_sig }))
    assert_equal 200, st_r2
    assert_equal "refund_completed", JSON.parse(resp_r2.join)["action"]
    assert_equal "completed", stored_refund.state

    # Handler raising exception returns generic 500 ProblemDetails without leaking internal detail
    boom_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      api_key: "pk_test_key",
      clock: -> { NOW },
      on_event: ->(_evt, _res) { raise RuntimeError, "db password leaked: sk_test_internal_db_99" }
    )
    body_boom, sig_boom = signed_payload(
      {
        "event_id" => "evt_boom_1",
        "event_type" => "invoice.confirming",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_boom_1", "is_test" => true }
      }
    )
    st_b, hdr_b, resp_b = boom_app.call(build_env(body: body_boom, headers: { "X-Webhook-Signature" => sig_boom }))
    parsed_b = assert_problem_response(st_b, hdr_b, resp_b, expected_status: 500, expected_code: "internal_error")
    refute_includes parsed_b["detail"], "db password"
    refute_includes parsed_b["detail"], "sk_test_internal"
  end

  def test_rfc9110_plain_http_header_extraction_rejects_malformed_alias_and_duplicate
    valid_sig = "t=#{NOW},v1=#{"a" * 64}"
    val, err = SpreePaymos::Webhook.extract_signature_header({ "X-Webhook-Signature" => valid_sig })
    assert_nil err
    assert_equal valid_sig, val

    # Duplicate case-variant headers rejected
    _, err_dup = SpreePaymos::Webhook.extract_signature_header(
      { "X-Webhook-Signature" => valid_sig, "x-webhook-signature" => valid_sig }
    )
    assert_equal "duplicate_signature_header", err_dup

    # Malformed RFC 9110 header name rejected
    _, err_bad_name = SpreePaymos::Webhook.extract_signature_header(
      { "Bad Header Name" => "1", "X-Webhook-Signature" => valid_sig }
    )
    assert_equal "malformed_header_name", err_bad_name

    # Alias header rejected
    alias_name = "X-Paymos-" + "Signature"
    _, err_alias = SpreePaymos::Webhook.extract_signature_header({ alias_name => valid_sig })
    assert_equal "alias_header_rejected", err_alias
  end

  def test_l19_terminal_state_guards_prevent_invalid_state_machine_transitions
    void_payment = MockPayment.new(
      number: "P400",
      state: "void",
      amount: BigDecimal("25.00"),
      currency: "USD",
      response_code: "inv_void_1",
      paymos_metadata: { "invoice_id" => "inv_void_1", "is_test" => true }
    )
    failed_payment = MockPayment.new(
      number: "P401",
      state: "failed",
      amount: BigDecimal("25.00"),
      currency: "USD",
      response_code: "inv_failed_1",
      paymos_metadata: { "invoice_id" => "inv_failed_1", "is_test" => true }
    )

    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      payment_finder: lambda { |inv_id, _|
        return void_payment if inv_id == "inv_void_1"
        return failed_payment if inv_id == "inv_failed_1"

        nil
      }
    )

    # invoice.paid arriving for an already-void payment does NOT call complete!
    b1, s1 = signed_payload(
      {
        "event_id" => "evt_void_paid",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_void_1", "status" => "paid", "is_test" => true }
      }
    )
    st1, _, r1 = app.call(build_env(body: b1, headers: { "X-Webhook-Signature" => s1 }))
    assert_equal 200, st1
    assert_equal "ignored_void_payment", JSON.parse(r1.join)["action"]
    assert_equal "void", void_payment.state
    assert_equal true, void_payment.paymos_metadata["settled_after_void"]

    # invoice.expired arriving for an already-failed payment does NOT call failure!
    b2, s2 = signed_payload(
      {
        "event_id" => "evt_already_failed",
        "event_type" => "invoice.expired",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_failed_1", "status" => "expired", "is_test" => true }
      }
    )
    st2, _, r2 = app.call(build_env(body: b2, headers: { "X-Webhook-Signature" => s2 }))
    assert_equal 200, st2
    assert_equal "already_failed", JSON.parse(r2.join)["action"]
    assert_equal "failed", failed_payment.state
  end

  def test_env_isolation_rejects_sandbox_in_live_missing_is_test_and_unconfigured_environment
    live_key = TestHelpers.synth_live_key("pk", "spree_live_key")

    # Boot-time validation rejects conflicting static api_key & expected_is_test
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, api_key: live_key, expected_is_test: true)
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: SECRET, expected_is_test: "false")
    end

    # 1. Live WebhookRackApp rejects signed sandbox invoice.paid (is_test: true) -> 403, never calls complete!
    live_payment = MockPayment.new(
      number: "P500",
      state: "checkout",
      amount: BigDecimal("99.00"),
      currency: "USD",
      response_code: "inv_live_500",
      paymos_metadata: {
        "invoice_id" => "inv_live_500",
        "external_order_id" => "R500-P500",
        "currency" => "USD",
        "is_test" => false
      }
    )
    on_event_calls = 0
    live_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      project_id: "prj_live_1",
      api_key: live_key,
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { inv_id == "inv_live_500" ? live_payment : nil },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )

    sbx_body, sbx_sig = signed_payload(
      {
        "event_id" => "evt_sbx_paid_in_live",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_live_500",
          "project_id" => "prj_live_1",
          "status" => "paid",
          "is_test" => true,
          "order" => { "external_id" => "R500-P500", "amount" => "99.00", "currency" => "USD" }
        }
      }
    )
    st, hdr, resp = live_app.call(build_env(body: sbx_body, headers: { "X-Webhook-Signature" => sbx_sig }))
    assert_problem_response(st, hdr, resp, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal "checkout", live_payment.state
    assert_equal 0, on_event_calls

    # 2. Missing, nil, string, and numeric data["is_test"] all fail closed with 400 invalid_payload
    [
      ["missing", {}],
      ["nil", { "is_test" => nil }],
      ["string_false", { "is_test" => "false" }],
      ["string_true", { "is_test" => "true" }],
      ["int_zero", { "is_test" => 0 }],
      ["int_one", { "is_test" => 1 }]
    ].each do |label, extra|
      bad_body, bad_sig = signed_payload(
        {
          "event_id" => "evt_bad_istest_#{label}",
          "event_type" => "invoice.paid",
          "version" => 1,
          "occurred_at" => NOW,
          "data" => {
            "invoice_id" => "inv_live_500",
            "project_id" => "prj_live_1",
            "status" => "paid",
            "order" => { "external_id" => "R500-P500", "amount" => "99.00", "currency" => "USD" }
          }.merge(extra)
        }
      )
      st_bad, hdr_bad, resp_bad = live_app.call(build_env(body: bad_body, headers: { "X-Webhook-Signature" => bad_sig }))
      assert_problem_response(st_bad, hdr_bad, resp_bad, expected_status: 400, expected_code: "invalid_payload")
      assert_equal "checkout", live_payment.state, label
    end
    assert_equal 0, on_event_calls

    # 3. Fail-closed when WebhookRackApp has NO api_key / expected_is_test AND payment metadata has NO is_test
    unpinned_payment = MockPayment.new(
      number: "P501",
      state: "checkout",
      amount: BigDecimal("99.00"),
      currency: "USD",
      response_code: "inv_unpinned_501",
      paymos_metadata: { "invoice_id" => "inv_unpinned_501" }
    )
    unpinned_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { inv_id == "inv_unpinned_501" ? unpinned_payment : nil },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )
    unpinned_body, unpinned_sig = signed_payload(
      {
        "event_id" => "evt_unpinned_sbx",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_unpinned_501",
          "status" => "paid",
          "is_test" => true,
          "order" => { "amount" => "99.00", "currency" => "USD" }
        }
      }
    )
    st_u, hdr_u, resp_u = unpinned_app.call(build_env(body: unpinned_body, headers: { "X-Webhook-Signature" => unpinned_sig }))
    assert_problem_response(st_u, hdr_u, resp_u, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal "checkout", unpinned_payment.state
    assert_equal 0, on_event_calls

    # O2 & A10-06 regression: unpinned mounts MUST NEVER deliver unverified sandbox events to on_event
    # even when payment_finder is present (invoice.confirming, non-refund withdrawal, unknown event).
    unpinned_leak_calls = 0
    unpinned_with_finder_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      require_known_event_type: false,
      payment_finder: ->(inv_id, _) { inv_id == "inv_live_500" ? live_payment : nil },
      on_event: ->(_evt, _res) { unpinned_leak_calls += 1 }
    )
    [
      ["evt_a1006_confirming", "invoice.confirming", { "invoice_id" => "inv_live_500", "is_test" => true }],
      ["evt_a1006_awaiting", "invoice.awaiting_payment", { "invoice_id" => "inv_live_500", "is_test" => true }],
      ["evt_a1006_wdr", "withdrawal.completed", { "withdrawal_id" => "wdr_1", "status" => "completed", "is_test" => true }],
      ["evt_a1006_custom", "custom.unknown", { "is_test" => true }]
    ].each do |eid, etype, edata|
      ebody, esig = signed_payload(
        {
          "event_id" => eid,
          "event_type" => etype,
          "version" => 1,
          "occurred_at" => NOW,
          "data" => edata
        }
      )
      st_leak, hdr_leak, resp_leak = unpinned_with_finder_app.call(
        build_env(body: ebody, headers: { "X-Webhook-Signature" => esig })
      )
      assert_problem_response(st_leak, hdr_leak, resp_leak, expected_status: 403, expected_code: "environment_mismatch")
    end
    # R5-A8-04: transient payment_not_found in finder-only mode returns retryable 503 (never 403)
    # and STILL never invokes on_event.
    missing_body, missing_sig = signed_payload(
      {
        "event_id" => "evt_a1006_missing",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_unknown_999", "status" => "paid", "is_test" => true }
      }
    )
    st_missing, hdr_missing, resp_missing = unpinned_with_finder_app.call(
      build_env(body: missing_body, headers: { "X-Webhook-Signature" => missing_sig })
    )
    assert_problem_response(st_missing, hdr_missing, resp_missing, expected_status: 503, expected_code: "payment_not_found")
    assert_equal 0, unpinned_leak_calls

    # O2 regression: standalone on_event-only mount with NO payment_finder/refund_finder/api_key/expected_is_test MUST fail closed 403
    standalone_unpinned_calls = 0
    standalone_unpinned_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      on_event: ->(_evt, _res) { standalone_unpinned_calls += 1 }
    )
    st_su, hdr_su, resp_su = standalone_unpinned_app.call(
      build_env(body: unpinned_body, headers: { "X-Webhook-Signature" => unpinned_sig })
    )
    assert_problem_response(st_su, hdr_su, resp_su, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal 0, standalone_unpinned_calls

    # 4. Direct WebhookProcessor.verify_common_bindings checks conflicting sources & missing flags
    sandbox_meta_payment = MockPayment.new(
      number: "P502",
      state: "checkout",
      amount: BigDecimal("10.00"),
      currency: "USD",
      response_code: "inv_sbx_meta",
      paymos_metadata: { "invoice_id" => "inv_sbx_meta", "is_test" => true }
    )
    assert_equal(
      "environment_mismatch",
      SpreePaymos::WebhookProcessor.verify_common_bindings(
        sandbox_meta_payment,
        "invoice.paid",
        { "invoice_id" => "inv_sbx_meta", "status" => "paid", "is_test" => true },
        project_id: nil,
        api_key: live_key
      )
    )
    assert_equal(
      "unconfigured_environment",
      SpreePaymos::WebhookProcessor.verify_common_bindings(
        unpinned_payment,
        "invoice.paid",
        { "invoice_id" => "inv_unpinned_501", "status" => "paid", "is_test" => false },
        project_id: nil,
        api_key: nil
      )
    )
    assert_equal(
      "missing_is_test",
      SpreePaymos::WebhookProcessor.verify_common_bindings(
        live_payment,
        "invoice.paid",
        { "invoice_id" => "inv_live_500", "project_id" => "prj_live_1", "status" => "paid" },
        project_id: "prj_live_1",
        api_key: live_key
      )
    )

    # 5. Genuine live invoice.paid completes live payment cleanly
    live_ok_body, live_ok_sig = signed_payload(
      {
        "event_id" => "evt_live_ok_500",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_live_500",
          "project_id" => "prj_live_1",
          "status" => "paid",
          "is_test" => false,
          "order" => { "external_id" => "R500-P500", "amount" => "99.00", "currency" => "USD" }
        }
      }
    )
    st_ok, _, resp_ok = live_app.call(build_env(body: live_ok_body, headers: { "X-Webhook-Signature" => live_ok_sig }))
    assert_equal 200, st_ok
    assert_equal "payment_completed", JSON.parse(resp_ok.join)["action"]
    assert_equal "completed", live_payment.state
    assert_equal 1, on_event_calls
  end

  def test_finder_only_mount_returns_retryable_503_for_payment_not_found_and_refund_not_found
    stored_payment = nil
    stored_refund = nil
    on_event_calls = 0

    finder_only_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { stored_payment && stored_payment.response_code == inv_id ? stored_payment : nil },
      refund_finder: ->(wdr_id, _inv_id, _ext_id) { stored_refund && stored_refund.transaction_id == wdr_id ? stored_refund : nil },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )

    # 1. Payment not yet committed -> HTTP 503 payment_not_found (NOT 403), dedup unmarked, on_event NOT called
    pay_body, pay_sig = signed_payload(
      {
        "event_id" => "evt_r5a804_pay_1",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_r5a804_1",
          "status" => "paid",
          "is_test" => false,
          "order" => { "external_id" => "R600-P600", "amount" => "30.00", "currency" => "USD" }
        }
      }
    )
    st_p1, hdr_p1, resp_p1 = finder_only_app.call(build_env(body: pay_body, headers: { "X-Webhook-Signature" => pay_sig }))
    assert_problem_response(st_p1, hdr_p1, resp_p1, expected_status: 503, expected_code: "payment_not_found")
    assert_equal 0, on_event_calls

    # Once local live payment commits, retry of SAME event_id verifies is_test from record and succeeds (200)
    stored_payment = MockPayment.new(
      number: "P600",
      state: "checkout",
      amount: BigDecimal("30.00"),
      currency: "USD",
      response_code: "inv_r5a804_1",
      paymos_metadata: { "invoice_id" => "inv_r5a804_1", "external_order_id" => "R600-P600", "currency" => "USD", "is_test" => false }
    )
    st_p2, _, resp_p2 = finder_only_app.call(build_env(body: pay_body, headers: { "X-Webhook-Signature" => pay_sig }))
    assert_equal 200, st_p2
    assert_equal "payment_completed", JSON.parse(resp_p2.join)["action"]
    assert_equal "completed", stored_payment.state
    assert_equal 1, on_event_calls

    # 2. Refund not yet committed -> HTTP 503 refund_not_found (NOT 403), dedup unmarked, on_event NOT called
    ref_body, ref_sig = signed_payload(
      {
        "event_id" => "evt_r5a804_ref_1",
        "event_type" => "withdrawal.completed",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "withdrawal_id" => "wdr_r5a804_1",
          "invoice_id" => "inv_r5a804_1",
          "external_order_id" => "spree-refund-r5a804-1",
          "type" => "refund",
          "status" => "completed",
          "is_test" => false
        }
      }
    )
    st_r1, hdr_r1, resp_r1 = finder_only_app.call(build_env(body: ref_body, headers: { "X-Webhook-Signature" => ref_sig }))
    assert_problem_response(st_r1, hdr_r1, resp_r1, expected_status: 503, expected_code: "refund_not_found")
    assert_equal 1, on_event_calls

    # Once local live refund commits, retry of SAME event_id verifies is_test from record and succeeds (200)
    stored_refund = MockRefund.new(
      transaction_id: "wdr_r5a804_1",
      state: "pending",
      paymos_metadata: {
        "withdrawal_id" => "wdr_r5a804_1",
        "invoice_id" => "inv_r5a804_1",
        "external_order_id" => "spree-refund-r5a804-1",
        "is_test" => false
      }
    )
    st_r2, _, resp_r2 = finder_only_app.call(build_env(body: ref_body, headers: { "X-Webhook-Signature" => ref_sig }))
    assert_equal 200, st_r2
    assert_equal "refund_completed", JSON.parse(resp_r2.join)["action"]
    assert_equal "completed", stored_refund.state
    assert_equal 2, on_event_calls
  end

  def test_r6_a6_02_403_environment_failures_unmark_deduplicator_so_redelivery_is_not_poisoned
    on_event_calls = 0

    # 1. invalid_metadata_is_test (e.g., string "false" in payment metadata) -> 403 unmarks event_id
    bad_meta_payment = MockPayment.new(
      number: "P701",
      state: "checkout",
      amount: BigDecimal("40.00"),
      currency: "USD",
      response_code: "inv_r6a602_meta",
      paymos_metadata: {
        "invoice_id" => "inv_r6a602_meta",
        "external_order_id" => "R701-P701",
        "currency" => "USD",
        "is_test" => "false"
      }
    )
    meta_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { inv_id == "inv_r6a602_meta" ? bad_meta_payment : nil },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )

    meta_body, meta_sig = signed_payload(
      {
        "event_id" => "evt_r6a602_invalid_meta",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_r6a602_meta",
          "status" => "paid",
          "is_test" => false,
          "order" => { "external_id" => "R701-P701", "amount" => "40.00", "currency" => "USD" }
        }
      }
    )

    st1, hdr1, resp1 = meta_app.call(build_env(body: meta_body, headers: { "X-Webhook-Signature" => meta_sig }))
    assert_problem_response(st1, hdr1, resp1, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal "checkout", bad_meta_payment.state
    assert_equal 0, on_event_calls

    # After fixing corrupt metadata to strict boolean false, redelivery of the SAME event_id succeeds (NOT duplicate!)
    bad_meta_payment.paymos_metadata["is_test"] = false
    st2, _, resp2 = meta_app.call(build_env(body: meta_body, headers: { "X-Webhook-Signature" => meta_sig }))
    assert_equal 200, st2
    parsed2 = JSON.parse(resp2.join)
    assert_equal false, parsed2["duplicate"]
    assert_equal "payment_completed", parsed2["action"]
    assert_equal "completed", bad_meta_payment.state
    assert_equal 1, on_event_calls

    # 2. environment_mismatch from stored record metadata -> 403 unmarks event_id so redelivery after fix succeeds
    mismatch_payment = MockPayment.new(
      number: "P702",
      state: "checkout",
      amount: BigDecimal("55.00"),
      currency: "USD",
      response_code: "inv_r6a602_env",
      paymos_metadata: {
        "invoice_id" => "inv_r6a602_env",
        "external_order_id" => "R702-P702",
        "currency" => "USD",
        "is_test" => true
      }
    )
    mismatch_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      expected_is_test: false,
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { inv_id == "inv_r6a602_env" ? mismatch_payment : nil },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )

    mismatch_body, mismatch_sig = signed_payload(
      {
        "event_id" => "evt_r6a602_env_mismatch",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_r6a602_env",
          "status" => "paid",
          "is_test" => false,
          "order" => { "external_id" => "R702-P702", "amount" => "55.00", "currency" => "USD" }
        }
      }
    )

    st3, hdr3, resp3 = mismatch_app.call(build_env(body: mismatch_body, headers: { "X-Webhook-Signature" => mismatch_sig }))
    assert_problem_response(st3, hdr3, resp3, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal "checkout", mismatch_payment.state
    assert_equal 1, on_event_calls

    # After correcting stored metadata to live (is_test: false), redelivery of the SAME event_id is NOT poisoned
    mismatch_payment.paymos_metadata["is_test"] = false
    st4, _, resp4 = mismatch_app.call(build_env(body: mismatch_body, headers: { "X-Webhook-Signature" => mismatch_sig }))
    assert_equal 200, st4
    parsed4 = JSON.parse(resp4.join)
    assert_equal false, parsed4["duplicate"]
    assert_equal "payment_completed", parsed4["action"]
    assert_equal "completed", mismatch_payment.state
    assert_equal 2, on_event_calls
  end

  def test_r9_a6_03_terminal_failed_invalid_and_void_payments_never_reopen_or_mutate_status
    assert_includes SpreePaymos::WebhookProcessor::TERMINAL_PAYMENT_STATES, "invalid"

    payments = {
      "inv_term_failed" => MockPayment.new(
        number: "P801",
        state: "failed",
        amount: BigDecimal("35.00"),
        currency: "USD",
        response_code: "inv_term_failed",
        paymos_metadata: { "invoice_id" => "inv_term_failed", "status" => "expired", "is_test" => true }
      ),
      "inv_term_invalid" => MockPayment.new(
        number: "P802",
        state: "invalid",
        amount: BigDecimal("35.00"),
        currency: "USD",
        response_code: "inv_term_invalid",
        paymos_metadata: { "invoice_id" => "inv_term_invalid", "status" => "invalid", "is_test" => true }
      ),
      "inv_term_void" => MockPayment.new(
        number: "P803",
        state: "void",
        amount: BigDecimal("35.00"),
        currency: "USD",
        response_code: "inv_term_void",
        paymos_metadata: { "invoice_id" => "inv_term_void", "status" => "cancelled", "is_test" => true }
      )
    }

    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      api_key: "pk_test_r9a603",
      clock: -> { NOW },
      payment_finder: ->(inv_id, _) { payments[inv_id] }
    )

    [
      ["inv_term_failed", "failed", "expired", "invoice.paid", "paid", "ignored_terminal_payment"],
      ["inv_term_failed", "failed", "expired", "invoice.paid_over", "paid_over", "ignored_terminal_payment"],
      ["inv_term_invalid", "invalid", "invalid", "invoice.paid", "paid", "ignored_terminal_payment"],
      ["inv_term_invalid", "invalid", "invalid", "invoice.paid_over", "paid_over", "ignored_terminal_payment"],
      ["inv_term_void", "void", "cancelled", "invoice.paid", "paid", "ignored_void_payment"],
      ["inv_term_void", "void", "cancelled", "invoice.paid_over", "paid_over", "ignored_void_payment"]
    ].each_with_index do |(inv_id, expected_state, expected_meta_status, event_type, payload_status, expected_action), idx|
      event_id = "evt_r9a603_#{idx}"
      body, sig = signed_payload(
        {
          "event_id" => event_id,
          "event_type" => event_type,
          "version" => 1,
          "occurred_at" => NOW,
          "data" => {
            "invoice_id" => inv_id,
            "status" => payload_status,
            "is_test" => true,
            "order" => { "amount" => "35.00", "currency" => "USD" },
            "payment" => { "network" => "TRC20", "currency" => "USDT" }
          }
        }
      )

      status, _, resp = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, status, "#{inv_id} #{event_type}"
      parsed = JSON.parse(resp.join)
      assert_equal expected_action, parsed["action"], "#{inv_id} #{event_type}"
      assert_equal false, parsed["duplicate"], "#{inv_id} #{event_type}"

      payment = payments[inv_id]
      assert_equal expected_state, payment.state, "#{inv_id} #{event_type}"
      assert_equal expected_meta_status, payment.paymos_metadata["status"], "#{inv_id} #{event_type}"
      assert_equal true, payment.paymos_metadata["settled_after_terminal"], "#{inv_id} #{event_type}"
      assert_equal true, payment.paymos_metadata["settled_after_void"], "#{inv_id} #{event_type}" if expected_state == "void"
      assert_includes payment.paymos_metadata["processed_event_ids"], event_id
      refute payment.paymos_metadata.key?("network"), "must not mutate settlement metadata on terminal payment"

      # Multi-worker DB-level dedup with a fresh in-memory deduplicator returns duplicate_event
      fresh_app = SpreePaymos::WebhookRackApp.new(
        webhook_secret: SECRET,
        api_key: "pk_test_r9a603",
        clock: -> { NOW },
        payment_finder: ->(id, _) { payments[id] }
      )
      dup_status, _, dup_resp = fresh_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, dup_status
      dup_parsed = JSON.parse(dup_resp.join)
      assert_equal true, dup_parsed["duplicate"]
      assert_equal "duplicate_event", dup_parsed["action"]
    end

    # invalid is in TERMINAL_PAYMENT_STATES so expired/cancelled webhooks also return ignored_terminal_payment
    [
      ["evt_r9a603_inv_exp", "invoice.expired", "expired"],
      ["evt_r9a603_inv_canc", "invoice.cancelled", "cancelled"]
    ].each do |eid, etype, estatus|
      body, sig = signed_payload(
        {
          "event_id" => eid,
          "event_type" => etype,
          "version" => 1,
          "occurred_at" => NOW,
          "data" => { "invoice_id" => "inv_term_invalid", "status" => estatus, "is_test" => true }
        }
      )
      st, _, resp = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st
      assert_equal "ignored_terminal_payment", JSON.parse(resp.join)["action"]
      assert_equal "invalid", payments["inv_term_invalid"].state
      assert_equal "invalid", payments["inv_term_invalid"].paymos_metadata["status"]
    end
  end

  def test_r10_a4_01_foreign_dashboard_overpayment_refunds_foreign_invoices_and_terminal_refund_guards
    on_event_calls = 0
    refunds = {
      "wdr_term_done" => MockRefund.new(
        transaction_id: "wdr_term_done",
        state: "completed",
        paymos_metadata: {
          "withdrawal_id" => "wdr_term_done",
          "invoice_id" => "inv_spree_done",
          "external_order_id" => "spree-refund-done",
          "status" => "completed",
          "is_test" => true
        }
      ),
      "wdr_term_failed" => MockRefund.new(
        transaction_id: "wdr_term_failed",
        state: "failed",
        paymos_metadata: {
          "withdrawal_id" => "wdr_term_failed",
          "invoice_id" => "inv_spree_fail",
          "external_order_id" => "spree-refund-fail",
          "status" => "failed",
          "is_test" => true
        }
      ),
      "wdr_term_cancelled" => MockRefund.new(
        transaction_id: "wdr_term_cancelled",
        state: "cancelled",
        paymos_metadata: {
          "withdrawal_id" => "wdr_term_cancelled",
          "invoice_id" => "inv_spree_canc",
          "external_order_id" => "spree-refund-canc",
          "status" => "cancelled",
          "is_test" => true
        }
      )
    }

    app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: SECRET,
      project_id: "prj_spree_1",
      api_key: "pk_test_r10a401",
      clock: -> { NOW },
      payment_finder: ->(_inv_id, _ext_id) { nil },
      refund_finder: ->(wdr_id, _inv_id, _ext_id) { refunds[wdr_id] },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )

    # 1. Foreign/Dashboard/overpayment refunds without local Spree::Refund -> HTTP 200 + dedup kept (zero 503 storms!)
    [
      [
        "evt_r10_foreign_proj_ref",
        "ignored_foreign_refund",
        {
          "withdrawal_id" => "wdr_other_prj",
          "invoice_id" => "inv_other_prj",
          "external_order_id" => "spree-refund-other-prj",
          "project_id" => "prj_other_999",
          "type" => "refund",
          "mode" => "full",
          "status" => "completed",
          "is_test" => true
        }
      ],
      [
        "evt_r10_foreign_cms_ref",
        "ignored_foreign_refund",
        {
          "withdrawal_id" => "wdr_woo_ref",
          "invoice_id" => "inv_woo_1",
          "external_order_id" => "woo-refund-101",
          "type" => "refund",
          "mode" => "full",
          "status" => "completed",
          "is_test" => true
        }
      ],
      [
        "evt_r10_dash_full_ref",
        "observed_external_refund",
        {
          "withdrawal_id" => "wdr_dash_full",
          "invoice_id" => "inv_spree_local_1",
          "external_order_id" => "dashboard-manual-1",
          "project_id" => "prj_spree_1",
          "type" => "refund",
          "mode" => "full",
          "status" => "completed",
          "is_test" => true
        }
      ],
      [
        "evt_r10_overpay_ref",
        "observed_external_refund",
        {
          "withdrawal_id" => "wdr_overpay_1",
          "invoice_id" => "inv_spree_local_1",
          "external_order_id" => "spree-refund-overpay-1",
          "project_id" => "prj_spree_1",
          "type" => "refund",
          "mode" => "overpayment",
          "status" => "completed",
          "is_test" => true
        }
      ]
    ].each do |eid, expected_action, data|
      body, sig = signed_payload(
        {
          "event_id" => eid,
          "event_type" => "withdrawal.completed",
          "version" => 1,
          "occurred_at" => NOW,
          "data" => data
        }
      )
      st1, _, r1 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st1, eid
      assert_equal expected_action, JSON.parse(r1.join)["action"], eid

      # Dedup remains marked on redelivery
      st2, _, r2 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st2, "#{eid} dup"
      assert_equal true, JSON.parse(r2.join)["duplicate"], "#{eid} dup"
    end

    # Genuine local Spree refund commit race (spree-refund-*, mode != overpayment, matching project) -> retryable 503
    race_ref_body, race_ref_sig = signed_payload(
      {
        "event_id" => "evt_r10_local_ref_race",
        "event_type" => "withdrawal.completed",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "withdrawal_id" => "wdr_local_race",
          "invoice_id" => "inv_spree_local_1",
          "external_order_id" => "spree-refund-777",
          "project_id" => "prj_spree_1",
          "type" => "refund",
          "mode" => "full",
          "status" => "completed",
          "is_test" => true
        }
      }
    )
    st_rr, hdr_rr, resp_rr = app.call(build_env(body: race_ref_body, headers: { "X-Webhook-Signature" => race_ref_sig }))
    assert_problem_response(st_rr, hdr_rr, resp_rr, expected_status: 503, expected_code: "refund_not_found")

    # 2. Foreign invoice.* (project_id mismatch OR foreign external_order_id prefix) -> HTTP 200 + dedup kept
    [
      [
        "evt_r10_foreign_inv_prj",
        {
          "invoice_id" => "inv_other_prj_1",
          "project_id" => "prj_other_999",
          "status" => "paid",
          "is_test" => true,
          "order" => { "external_id" => "R900-P900", "amount" => "25.00", "currency" => "USD" }
        }
      ],
      [
        "evt_r10_foreign_inv_prefix",
        {
          "invoice_id" => "inv_other_woo_1",
          "project_id" => "prj_spree_1",
          "status" => "paid",
          "is_test" => true,
          "order" => { "external_id" => "woo-order-555", "amount" => "25.00", "currency" => "USD" }
        }
      ]
    ].each do |eid, data|
      body, sig = signed_payload(
        {
          "event_id" => eid,
          "event_type" => "invoice.paid",
          "version" => 1,
          "occurred_at" => NOW,
          "data" => data
        }
      )
      st1, _, r1 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st1, eid
      assert_equal "ignored_foreign_invoice", JSON.parse(r1.join)["action"], eid

      st2, _, r2 = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st2, "#{eid} dup"
      assert_equal true, JSON.parse(r2.join)["duplicate"], "#{eid} dup"
    end

    # Genuine local Spree invoice commit race (R901-P901, matching project) -> retryable 503
    race_inv_body, race_inv_sig = signed_payload(
      {
        "event_id" => "evt_r10_local_inv_race",
        "event_type" => "invoice.paid",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "invoice_id" => "inv_local_race_901",
          "project_id" => "prj_spree_1",
          "status" => "paid",
          "is_test" => true,
          "order" => { "external_id" => "R901-P901", "amount" => "25.00", "currency" => "USD" }
        }
      }
    )
    st_ri, hdr_ri, resp_ri = app.call(build_env(body: race_inv_body, headers: { "X-Webhook-Signature" => race_inv_sig }))
    assert_problem_response(st_ri, hdr_ri, resp_ri, expected_status: 503, expected_code: "payment_not_found")
    assert_equal 0, on_event_calls

    # 3. Terminal refund status guards: block completed <-> failed/cancelled, allow withdrawal.completion_rewound
    [
      ["evt_r10_done_to_fail", "withdrawal.failed", "wdr_term_done", "inv_spree_done", "spree-refund-done", "failed", "completed"],
      ["evt_r10_done_to_canc", "withdrawal.cancelled", "wdr_term_done", "inv_spree_done", "spree-refund-done", "cancelled", "completed"],
      ["evt_r10_fail_to_done", "withdrawal.completed", "wdr_term_failed", "inv_spree_fail", "spree-refund-fail", "completed", "failed"],
      ["evt_r10_canc_to_done", "withdrawal.completed", "wdr_term_cancelled", "inv_spree_canc", "spree-refund-canc", "completed", "cancelled"]
    ].each do |eid, etype, wdr_id, inv_id, ext_id, payload_status, expected_state|
      body, sig = signed_payload(
        {
          "event_id" => eid,
          "event_type" => etype,
          "version" => 1,
          "occurred_at" => NOW,
          "data" => {
            "withdrawal_id" => wdr_id,
            "invoice_id" => inv_id,
            "external_order_id" => ext_id,
            "project_id" => "prj_spree_1",
            "type" => "refund",
            "status" => payload_status,
            "is_test" => true
          }
        }
      )
      st, _, r = app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
      assert_equal 200, st, eid
      assert_equal "ignored_terminal_refund", JSON.parse(r.join)["action"], eid
      assert_equal expected_state, refunds[wdr_id].state, eid
      assert_equal expected_state, refunds[wdr_id].paymos_metadata["status"], eid
    end

    # withdrawal.completion_rewound MUST STILL work on a "completed" refund!
    rewound_body, rewound_sig = signed_payload(
      {
        "event_id" => "evt_r10_done_rewound",
        "event_type" => "withdrawal.completion_rewound",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => {
          "withdrawal_id" => "wdr_term_done",
          "invoice_id" => "inv_spree_done",
          "external_order_id" => "spree-refund-done",
          "project_id" => "prj_spree_1",
          "type" => "refund",
          "status" => "signed",
          "is_test" => true
        }
      }
    )
    st_rw, _, r_rw = app.call(build_env(body: rewound_body, headers: { "X-Webhook-Signature" => rewound_sig }))
    assert_equal 200, st_rw
    assert_equal "refund_signed", JSON.parse(r_rw.join)["action"]
    assert_equal "signed", refunds["wdr_term_done"].state
    assert_equal "signed", refunds["wdr_term_done"].paymos_metadata["status"]
    assert_equal true, refunds["wdr_term_done"].paymos_metadata["completion_rewound"]
  end

  def test_r10_a4_09_explicit_whsec_prefix_parity_with_unprefixed_compatibility
    live_key = TestHelpers.synth_live_key("pk", "r10_live_key")
    test_key = "pk_test_r10_test_key"

    assert_equal :live, SpreePaymos::Redactor.webhook_secret_environment("whsec_live_abc")
    assert_equal :sandbox, SpreePaymos::Redactor.webhook_secret_environment("whsec_test_abc")
    assert_nil SpreePaymos::Redactor.webhook_secret_environment("whsec_generic_abc")

    # Boot-time static rejection of explicit live/test prefix mismatch (primary & previous)
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_test_mismatch", api_key: live_key)
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_live_mismatch", api_key: test_key)
    end
    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::WebhookRackApp.new(
        webhook_secret: "whsec_live_primary",
        previous_webhook_secret: "whsec_test_prev",
        api_key: live_key
      )
    end

    # Matching explicit prefixes and generic unprefixed whsec_* are accepted
    SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_live_ok", api_key: live_key)
    SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_test_ok", api_key: test_key)
    SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_generic_ok", api_key: live_key)
    SpreePaymos::WebhookRackApp.new(webhook_secret: "whsec_generic_ok", api_key: test_key)

    # Dynamic callable mismatch fails closed with 403 environment_mismatch strictly BEFORE dedup/on_event
    on_event_calls = 0
    dedup = SpreePaymos::Webhook::EventDeduplicator.new
    dyn_app = SpreePaymos::WebhookRackApp.new(
      webhook_secret: -> { "whsec_test_dynamic" },
      api_key: -> { live_key },
      deduplicator: dedup,
      clock: -> { NOW },
      on_event: ->(_evt, _res) { on_event_calls += 1 }
    )
    body, sig = signed_payload(
      {
        "event_id" => "evt_r10_dyn_whsec_mismatch",
        "event_type" => "invoice.confirming",
        "version" => 1,
        "occurred_at" => NOW,
        "data" => { "invoice_id" => "inv_dyn_1", "is_test" => false }
      },
      secret: "whsec_test_dynamic"
    )
    st, hdr, resp = dyn_app.call(build_env(body: body, headers: { "X-Webhook-Signature" => sig }))
    assert_problem_response(st, hdr, resp, expected_status: 403, expected_code: "environment_mismatch")
    assert_equal 0, on_event_calls
    refute dedup.seen?("evt_r10_dyn_whsec_mismatch")
  end
end
