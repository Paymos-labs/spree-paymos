# frozen_string_literal: true

require_relative "test_helper"

# Verbatim verification of ALL 20/20 Paymos SDK conformance vectors from contract.json:
# - 3 request signing vectors (post_signing, post_empty_body_signing, get_query_signing)
# - 1 multi-v1 webhook vector (webhook)
# - 16 TON raw/friendly/v1/v2 webhook vectors (ton_webhooks.vectors)
# Plus RFC 9457 problem_details.flat & multi, invoice products, and refund wire invariants.
class TestConformance < Minitest::Test
  VECTORS = TestHelpers::VECTORS

  def test_vector_01_post_signing
    vec = VECTORS.fetch("post_signing")
    assert_equal "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", vec["signature"]

    signed = SpreePaymos::Signer.sign_request(
      api_key: vec["api_key"],
      api_secret: vec["api_secret"],
      timestamp: vec["timestamp"],
      method: vec["method"],
      path: vec["path"],
      query: vec["query"],
      body: vec["body"]
    )
    assert_equal vec["body_sha256"], signed.body_hash
    assert_equal vec["signature"], signed.signature
    assert_equal vec["authorization"], signed.authorization
    assert_equal vec["authorization"], signed.headers["Authorization"]
    assert_equal vec["timestamp"], signed.headers["X-Request-Timestamp"]
  end

  def test_vector_02_post_empty_body_signing
    vec = VECTORS.fetch("post_empty_body_signing")
    assert_equal "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", vec["signature"]
    assert_equal "", SpreePaymos::Signer.sha256_body_hash("")
    assert_equal "", SpreePaymos::Signer.sha256_body_hash("".b)
    assert_equal "", SpreePaymos::Signer.sha256_body_hash(nil)

    signed = SpreePaymos::Signer.sign_request(
      api_key: vec["api_key"],
      api_secret: vec["api_secret"],
      timestamp: vec["timestamp"],
      method: vec["method"],
      path: vec["path"],
      query: vec["query"],
      body: vec["body"]
    )
    assert_equal "", signed.body_hash
    assert signed.string_to_sign.end_with?("\n")
    assert_equal vec["signature"], signed.signature
    assert_equal vec["authorization"], signed.authorization
  end

  def test_vector_03_get_query_signing
    vec = VECTORS.fetch("get_query_signing")
    assert_equal "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", vec["signature"]

    built_query = SpreePaymos::Signer.canonicalize_query(
      {
        "status" => %w[paid_over paid],
        "project_id" => "prj/a",
        "limit" => 50
      }
    )
    assert_equal vec["query"], built_query

    signed_from_str = SpreePaymos::Signer.sign_request(
      api_key: vec["api_key"],
      api_secret: vec["api_secret"],
      timestamp: vec["timestamp"],
      method: vec["method"],
      path: vec["path"],
      query: vec["query"],
      body: vec["body"]
    )
    signed_from_map = SpreePaymos::Signer.sign_request(
      api_key: vec["api_key"],
      api_secret: vec["api_secret"],
      timestamp: vec["timestamp"],
      method: vec["method"],
      path: vec["path"],
      query: { "status" => %w[paid_over paid], "project_id" => "prj/a", "limit" => 50 },
      body: nil
    )
    assert_equal vec["signature"], signed_from_str.signature
    assert_equal vec["signature"], signed_from_map.signature
  end

  def test_vector_04_multi_v1_webhook
    vec = VECTORS.fetch("webhook")
    assert_equal "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", vec["signature"]

    result = SpreePaymos::Webhook.verify_signature_detailed(
      raw_body: vec["raw_body"],
      signature_header: vec["header"],
      secret: vec["secret"],
      tolerance_seconds: vec["tolerance_seconds"],
      now_seconds: vec["now"]
    )
    assert result.valid?
    assert_equal 1, result.matched_index
    assert_equal 2, result.signature_count
    assert_equal vec["timestamp"], result.timestamp

    parsed = SpreePaymos::Webhook.parse_event(
      raw_body: vec["raw_body"],
      signature_header: vec["header"],
      secret: vec["secret"],
      tolerance_seconds: vec["tolerance_seconds"],
      now_seconds: vec["now"],
      require_known_event_type: true
    )
    assert_equal "evt_123", parsed["event_id"]
    assert_equal "invoice.paid", parsed["event_type"]
    assert_equal "inv_123", parsed.dig("data", "invoice_id")
  end

  # Dynamically define 16 distinct test methods for vectors 05..20 (all TON webhooks).
  VECTORS.fetch("ton_webhooks").fetch("vectors").each_with_index do |vector, idx|
    define_method(:"test_vector_#{format("%02d", idx + 5)}_ton_#{vector["name"]}") do
      secret = VECTORS.fetch("ton_webhooks").fetch("secret")
      now = VECTORS.fetch("ton_webhooks").fetch("now")

      assert SpreePaymos::Webhook.verify_signature(
        raw_body: vector["raw_body"],
        signature_header: vector["header"],
        secret: secret,
        now_seconds: now
      )

      event = SpreePaymos::Webhook.parse_event(
        raw_body: vector["raw_body"],
        signature_header: vector["header"],
        secret: secret,
        now_seconds: now,
        require_known_event_type: true
      )
      assert_equal vector["event_id"], event["event_id"]
      assert_equal vector["event_type"], event["event_type"]
      assert_equal vector["version"], event["version"]
      vector["expect"].each do |expectation|
        actual = TestHelpers.resolve_path(event["data"], expectation["path"])
        assert_equal expectation["value"], actual
      end
    end
  end

  def test_total_conformance_vector_count_is_20
    ton_count = VECTORS.fetch("ton_webhooks").fetch("vectors").length
    assert_equal 16, ton_count
    assert_equal 20, 3 + 1 + ton_count
  end

  def test_problem_details_flat_and_multi_preserve_top_level_fields
    flat_raw = JSON.generate(VECTORS.dig("problem_details", "flat"))
    flat = SpreePaymos::ProblemDetails.parse(flat_raw, expected_status: 409)
    refute_nil flat
    assert_equal "about:blank", flat.type
    assert_equal "Conflict", flat.title
    assert_equal 409, flat.status
    assert_equal "Conflict.", flat.detail
    assert_equal "conflict", flat.code
    assert_equal "client_request_id", flat.field
    assert_empty flat.errors

    multi_raw = JSON.generate(VECTORS.dig("problem_details", "multi"))
    multi = SpreePaymos::ProblemDetails.parse(multi_raw, expected_status: 400)
    refute_nil multi
    assert_equal "about:blank", multi.type
    assert_equal "Bad Request", multi.title
    assert_equal 400, multi.status
    assert_equal "Validation failed.", multi.detail
    assert_equal "validation_failed", multi.code
    # Top-level field stays nil and is NEVER promoted from individual field errors.
    assert_nil multi.field
    assert_equal 1, multi.errors.length
    first_field_error = multi.errors.first
    assert_equal "field_required", first_field_error.code
    assert_equal "address", first_field_error.field
    assert_equal "Required.", first_field_error.message
  end

  def test_invoice_products_contract_vectors
    inv_vectors = VECTORS.fetch("invoices")

    single = inv_vectors.dig("create_single_product", "body")
    assert_equal single, SpreePaymos::Payloads.build_invoice_payload_from_hash(single)

    multi = inv_vectors.dig("create_multi_product", "body")
    assert_equal multi, SpreePaymos::Payloads.build_invoice_payload_from_hash(multi)

    legacy = inv_vectors.dig("legacy_without_products", "body")
    assert_equal legacy, SpreePaymos::Payloads.build_invoice_payload_from_hash(legacy)

    null_prod = inv_vectors.dig("null_products", "body")
    built_null = SpreePaymos::Payloads.build_invoice_payload_from_hash(null_prod)
    refute built_null.key?("products")
    assert_equal "order-null-products-1", built_null["external_order_id"]

    # Optional description omitted when nil; extra product fields rejected.
    built_omit_desc = SpreePaymos::Payloads.build_invoice_payload(
      project_id: "prj_1",
      amount: "12.00",
      currency: "USD",
      external_order_id: "ord-omit-desc",
      products: [{ "title" => "VIP Pass", "description" => nil, "quantity" => 1, "unit_amount" => "12.00" }]
    )
    first_item = built_omit_desc.fetch("products").first
    refute first_item.key?("description")

    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::Payloads.build_invoice_payload(
        project_id: "prj_1",
        amount: "12.00",
        currency: "USD",
        external_order_id: "ord-bad-prod",
        products: [{ "title" => "VIP", "quantity" => 1, "unit_amount" => "12.00", "unknown" => 1 }]
      )
    end
  end

  def test_refund_wire_contract_vectors
    refund_vectors = VECTORS.fetch("refunds")
    create_body = refund_vectors.dig("create", "body")
    built_full = SpreePaymos::Payloads.build_refund_payload(
      invoice_id: create_body["invoice_id"],
      mode: create_body["mode"],
      external_order_id: create_body["external_order_id"]
    )
    assert_equal create_body, built_full

    overpay_body = refund_vectors.dig("overpayment", "body")
    built_over = SpreePaymos::Payloads.build_refund_payload(
      invoice_id: overpay_body["invoice_id"],
      mode: overpay_body["mode"],
      external_order_id: overpay_body["external_order_id"]
    )
    assert_equal overpay_body, built_over

    # Every server-calculated rejected field MUST raise ConfigurationError.
    refund_vectors.dig("create", "rejected_fields").each do |bad_field|
      assert_raises(SpreePaymos::ConfigurationError) do
        SpreePaymos::Payloads.build_refund_payload(
          invoice_id: create_body["invoice_id"],
          mode: "full",
          external_order_id: "refund-reject-#{bad_field}",
          bad_field.to_sym => "10.00"
        )
      end
    end
  end
end
