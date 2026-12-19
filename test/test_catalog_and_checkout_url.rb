# frozen_string_literal: true

require_relative "test_helper"

class TestCatalogAndCheckoutUrl < Minitest::Test
  def test_catalog_assets_strict_separation
    assert_equal %w[USDT USDC USD1 DAI], SpreePaymos::Catalog::STABLECOINS
    assert_equal %w[XAUT], SpreePaymos::Catalog::GOLD_BACKED_ASSETS
    assert_equal 5, SpreePaymos::Catalog::CRYPTO_CURRENCIES.length

    SpreePaymos::Catalog::STABLECOINS.each do |coin|
      assert SpreePaymos::Catalog.stablecoin?(coin)
      refute SpreePaymos::Catalog.gold_backed_asset?(coin)
      assert_equal 2, SpreePaymos::Catalog.currency_minor_units(coin)
    end

    refute SpreePaymos::Catalog.stablecoin?("XAUT")
    assert SpreePaymos::Catalog.gold_backed_asset?("XAUT")
    assert SpreePaymos::Catalog.crypto_currency?("XAUT")
    assert_equal 6, SpreePaymos::Catalog.currency_minor_units("XAUT")
  end

  def test_catalog_networks_13_deposit_vs_11_withdrawal_and_channels
    assert_equal 13, SpreePaymos::Catalog::DEPOSIT_NETWORKS.length
    assert_equal 11, SpreePaymos::Catalog::WITHDRAWAL_NETWORKS.length
    assert_equal SpreePaymos::Catalog::WITHDRAWAL_NETWORKS, SpreePaymos::Catalog::PAYMENT_CHANNEL_NETWORKS
    assert_equal %w[NEAR SUI], SpreePaymos::Catalog::DEPOSIT_ONLY_NETWORKS

    %w[NEAR SUI].each do |dep_only|
      assert SpreePaymos::Catalog.deposit_network?(dep_only)
      assert SpreePaymos::Catalog.deposit_only_network?(dep_only)
      refute SpreePaymos::Catalog.withdrawal_network?(dep_only)
      refute SpreePaymos::Catalog.payment_channel_network?(dep_only)
    end
  end

  def test_catalog_45_fiats_9_statuses_and_18_webhook_events
    assert_equal 45, SpreePaymos::Catalog::FIAT_CURRENCIES.length
    assert_equal 50, SpreePaymos::Catalog::SUPPORTED_CURRENCIES.length

    zero_dp = SpreePaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 0 }.keys.sort
    three_dp = SpreePaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 3 }.keys.sort
    two_dp = SpreePaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 2 }.keys

    assert_equal %w[CLP JPY KRW VND], zero_dp
    assert_equal %w[BHD KWD], three_dp
    assert_equal 39, two_dp.length

    assert_equal 9, SpreePaymos::Catalog::INVOICE_STATUSES.length
    assert_equal %w[
      awaiting_client awaiting_payment confirming underpaid_waiting
      paid paid_over underpaid expired cancelled
    ], SpreePaymos::Catalog::INVOICE_STATUSES

    assert_equal 18, SpreePaymos::Catalog::WEBHOOK_EVENTS.length
    assert_equal 9, SpreePaymos::Catalog::INVOICE_WEBHOOK_EVENTS.length
    assert_equal 3, SpreePaymos::Catalog::PAYMENT_CHANNEL_WEBHOOK_EVENTS.length
    assert_equal 6, SpreePaymos::Catalog::WITHDRAWAL_WEBHOOK_EVENTS.length
    assert SpreePaymos::Catalog.webhook_event?("invoice.cancelled")
    refute SpreePaymos::Catalog.webhook_event?("invoice.canceled")
    refute SpreePaymos::Catalog.webhook_event?("refund.completed")
  end

  def test_hosted_checkout_url_strict_allowlist
    valid_urls = [
      "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
      "https://pay.paymos.io/i/inv_prod_1",
      "https://checkout.paymos.io/invoice/#{"a" * 128}",
      "https://pay.paymos.io/i/a"
    ]
    valid_urls.each do |url|
      assert SpreePaymos::CheckoutUrl.valid_hosted_checkout_url?(url), "Expected valid: #{url}"
      assert_equal url, SpreePaymos::CheckoutUrl.validate_hosted_checkout_url(url)
    end

    invalid_urls = [
      "http://checkout.paymos.io/invoice/inv_1",
      "HTTPS://checkout.paymos.io/invoice/inv_1",
      "https://CHECKOUT.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io./invoice/inv_1",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://user@checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/invoice/inv_1?foo=bar",
      "https://checkout.paymos.io/invoice/inv_1#frag",
      "https://checkout.paymos.io/invoice/inv%5f1",
      "https://checkout.paymos.io/invoice/../inv_1",
      "https://checkout.paymos.io/invoice/inv_1\\x",
      "https://checkout.paymos.io/invoice/inv_1\n",
      "https://checkout.paymos.io/invoice/inv_\u00e9",
      "https://checkout.paymos.io/invoice/pk_test_abc",
      "https://checkout.paymos.io/invoice/pk_abc",
      "https://checkout.paymos.io/invoice/rk_test_abc",
      "https://checkout.paymos.io/invoice/rk_abc",
      "https://checkout.paymos.io/invoice/sk_test_abc",
      "https://checkout.paymos.io/invoice/sk_abc",
      "https://checkout.paymos.io/invoice/rs_test_abc",
      "https://checkout.paymos.io/invoice/rs_abc",
      "https://checkout.paymos.io/invoice/whsec_abc",
      "https://checkout.paymos.io/invoice/wgt_abc",
      "https://checkout.paymos.io/invoice/",
      "https://checkout.paymos.io/invoice/#{"a" * 129}",
      "https://evil.example.com/invoice/inv_1",
      "https://paymos." + "io/pay/inv_1",
      "https://paymos." + "io/i/inv_1"
    ]
    invalid_urls.each do |url|
      refute SpreePaymos::CheckoutUrl.valid_hosted_checkout_url?(url), "Expected invalid: #{url.inspect}"
      assert_raises(ArgumentError) { SpreePaymos::CheckoutUrl.validate_hosted_checkout_url(url) }
    end
  end

  def test_api_base_url_lock_and_loopback_opt_in
    assert_equal "https://api.paymos.io", SpreePaymos::CheckoutUrl.validate_api_base_url("https://api.paymos.io")
    assert_equal "https://api.paymos.io", SpreePaymos::CheckoutUrl.validate_api_base_url("https://api.paymos.io/")

    # Loopback rejected unless allow_loopback_http: true
    assert_raises(ArgumentError) { SpreePaymos::CheckoutUrl.validate_api_base_url("http://127.0.0.1:8080") }
    assert_raises(ArgumentError) { SpreePaymos::CheckoutUrl.validate_api_base_url("http://localhost:8080") }
    assert_raises(ArgumentError) { SpreePaymos::CheckoutUrl.validate_api_base_url("http://[::1]:8080") }

    assert_equal "http://127.0.0.1:8080",
                 SpreePaymos::CheckoutUrl.validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http: true)
    assert_equal "http://localhost:9292",
                 SpreePaymos::CheckoutUrl.validate_api_base_url("http://localhost:9292/", allow_loopback_http: true)
    assert_equal "http://[::1]:4000",
                 SpreePaymos::CheckoutUrl.validate_api_base_url("http://[::1]:4000", allow_loopback_http: true)

    # Rejects non-canonical or untrusted origins even with allow_loopback_http: true
    [
      "https://evil.example.com",
      "http://api.paymos.io",
      "https://API.PAYMOS.IO",
      "https://api.paymos.io:443",
      "https://user@api.paymos.io",
      "http://127.0.0.1:0",
      "http://127.0.0.1:70000",
      "http://127.0.0.1:8080/v1"
    ].each do |bad|
      assert_raises(ArgumentError, "Expected rejection for #{bad}") do
        SpreePaymos::CheckoutUrl.validate_api_base_url(bad, allow_loopback_http: true)
      end
    end
  end

  def test_api_path_rejects_matrix_params_traversal_and_excess_percent_depth
    assert_equal "/v1/invoices", SpreePaymos::CheckoutUrl.validate_api_path("/v1/invoices")

    [
      "/v1/invoices;foo=bar",
      "/v1/time;x=1",
      "/v1/balances%3bx=1",
      "/v1/invoices%253bfoo=1",
      "/v1/../balances",
      "/v1/%2e%2e/balances",
      "/v1//invoices",
      "/v1/invoices?limit=1",
      "/v1/invoices#frag",
      "/v1/invoices\\x",
      "/v1/%25252525252574ime"
    ].each do |bad_path|
      assert_raises(ArgumentError, "Expected rejection for #{bad_path}") do
        SpreePaymos::CheckoutUrl.validate_api_path(bad_path)
      end
    end

    # L-20: True 7-pass nested percent-encoding specifically triggers depth limit; 6-pass decodes to /v1/time.
    err_depth = assert_raises(ArgumentError) do
      SpreePaymos::CheckoutUrl.validate_api_path("/v1/%25252525252574ime")
    end
    assert_includes err_depth.message, "excessive nested percent-encoding"
    assert SpreePaymos::Signer.unsigned_route?("/v1/%252525252574ime")

    # H-8: encode_path_segment rejects bare key prefixes too
    %w[pk_abc rk_abc sk_abc rs_abc whsec_abc wgt_abc].each do |seg|
      assert_raises(ArgumentError) { SpreePaymos::CheckoutUrl.encode_path_segment(seg) }
    end
  end

  def test_currency_minor_units_formatting_and_invoice_network_rules
    assert_equal "1000", SpreePaymos::Payloads.format_amount_for_currency("1000", "JPY")
    assert_equal "1.250", SpreePaymos::Payloads.format_amount_for_currency("1.25", "KWD")
    assert_equal "10.50", SpreePaymos::Payloads.format_amount_for_currency(BigDecimal("10.5"), "USD")
    assert_equal "0.001234", SpreePaymos::Payloads.format_amount_for_currency("0.001234", "XAUT")

    # Reject excess decimals silently rounding money or Float binary precision
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::Payloads.format_amount_for_currency("100.5", "JPY") }
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::Payloads.format_amount_for_currency("10.123", "USD") }
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::Payloads.format_amount_for_currency("1.1234", "BHD") }
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::Payloads.format_amount_for_currency("0.0000001", "XAUT") }
    assert_raises(SpreePaymos::ConfigurationError) { SpreePaymos::Payloads.format_amount_for_currency(10.5, "USD") }

    # network allowed for crypto invoices (all 13 deposit networks), rejected for fiat invoices
    payload_crypto = SpreePaymos::Payloads.build_invoice_payload(
      project_id: "prj_1",
      amount: "10.00",
      currency: "USDT",
      external_order_id: "ord-near-1",
      network: "NEAR"
    )
    assert_equal "NEAR", payload_crypto["network"]

    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::Payloads.build_invoice_payload(
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-fiat-net",
        network: "TRC20"
      )
    end

    # R2-H1: POST /v1/invoices external_order_id strictly enforces 1..128 UTF-16 code units
    ok_128 = SpreePaymos::Payloads.build_invoice_payload(
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "o" * 128
    )
    assert_equal 128, ok_128["external_order_id"].length

    assert_raises(SpreePaymos::ConfigurationError) do
      SpreePaymos::Payloads.build_invoice_payload(
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "o" * 129
      )
    end
  end
end
