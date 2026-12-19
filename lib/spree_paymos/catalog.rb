# frozen_string_literal: true

require_relative "version"

module SpreePaymos
  # Canonical Paymos Merchant API v1 constants, assets, networks, currencies,
  # invoice statuses, and webhook event types.
  module Catalog
    PLUGIN_VERSION = SpreePaymos::VERSION
    USER_AGENT = "paymos-spree/#{PLUGIN_VERSION}"

    # Single shared API host for BOTH Production (pk_live_*/rk_live_*) and
    # Sandbox (pk_test_*/rk_test_*).
    API_BASE_URL = "https://api.paymos.io"

    CHECKOUT_HOSTS = %w[checkout.paymos.io pay.paymos.io].freeze
    CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
    PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

    AUTHORIZATION_HEADER = "Authorization"
    AUTHORIZATION_SCHEME = "HMAC-SHA256"
    AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
    REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
    WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

    PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
    ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes"
    PROBLEM_TYPE_PREFIX = "#{ERROR_CODES_DOCS_URL}#"

    DEFAULT_TIMEOUT_SECONDS = 30.0
    DEFAULT_MAX_RESPONSE_BYTES = 1_048_576 # 1 MiB
    DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576 # 1 MiB

    DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
    MIN_WEBHOOK_TOLERANCE_SECONDS = 0
    MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
    MAX_UNIX_TIMESTAMP = 999_999_999_999

    # Strict 8-field allowlist for POST /v1/invoices.
    INVOICE_CREATE_ALLOWED_FIELDS = %w[
      project_id
      amount
      currency
      external_order_id
      network
      customer_fee_percent
      client_id
      products
    ].freeze

    # Strict 2-field allowlist for POST /v1/payment-channels (no network field).
    PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS = %w[
      project_id
      external_id
    ].freeze

    # Strict 3-field allowlist for POST /v1/refunds (amount is server-calculated).
    REFUND_CREATE_ALLOWED_FIELDS = %w[
      invoice_id
      mode
      external_order_id
    ].freeze

    REFUND_MODES = %w[full overpayment].freeze

    # 4 supported stablecoins (2 invoice decimal places).
    STABLECOINS = %w[USDT USDC USD1 DAI].freeze

    # 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
    GOLD_BACKED_ASSETS = %w[XAUT].freeze

    # All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
    CRYPTO_CURRENCIES = (STABLECOINS + GOLD_BACKED_ASSETS).freeze

    CRYPTO_MINOR_UNITS = {
      "USDT" => 2,
      "USDC" => 2,
      "USD1" => 2,
      "DAI" => 2,
      "XAUT" => 6
    }.freeze

    # Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
    # - 4 zero-decimal currencies: JPY, KRW, VND, CLP
    # - 2 three-decimal currencies: BHD, KWD
    # - 39 two-decimal currencies
    FIAT_MINOR_UNITS = {
      # 0 decimals (4)
      "JPY" => 0,
      "KRW" => 0,
      "VND" => 0,
      "CLP" => 0,
      # 3 decimals (2)
      "BHD" => 3,
      "KWD" => 3,
      # 2 decimals (39)
      "USD" => 2,
      "EUR" => 2,
      "GBP" => 2,
      "CHF" => 2,
      "CAD" => 2,
      "AUD" => 2,
      "NZD" => 2,
      "PLN" => 2,
      "CZK" => 2,
      "DKK" => 2,
      "SEK" => 2,
      "NOK" => 2,
      "HUF" => 2,
      "RUB" => 2,
      "UAH" => 2,
      "GEL" => 2,
      "CNY" => 2,
      "HKD" => 2,
      "INR" => 2,
      "IDR" => 2,
      "MYR" => 2,
      "PHP" => 2,
      "THB" => 2,
      "PKR" => 2,
      "SGD" => 2,
      "BRL" => 2,
      "MXN" => 2,
      "ARS" => 2,
      "TRY" => 2,
      "AED" => 2,
      "ILS" => 2,
      "NGN" => 2,
      "ZAR" => 2,
      "BDT" => 2,
      "BMD" => 2,
      "LKR" => 2,
      "MMK" => 2,
      "SAR" => 2,
      "TWD" => 2
    }.freeze

    FIAT_CURRENCIES = FIAT_MINOR_UNITS.keys.freeze

    SUPPORTED_CURRENCY_MINOR_UNITS = FIAT_MINOR_UNITS.merge(CRYPTO_MINOR_UNITS).freeze
    SUPPORTED_CURRENCIES = (FIAT_CURRENCIES + CRYPTO_CURRENCIES).freeze

    # 13 mainnet invoice deposit networks.
    DEPOSIT_NETWORKS = %w[
      TRC20
      ERC20
      BEP20
      POLYGON
      ARBITRUM
      OPTIMISM
      BASE
      TON
      AVAX
      SOL
      NEAR
      SUI
      PLASMA
    ].freeze

    # 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
    WITHDRAWAL_NETWORKS = %w[
      TRC20
      ERC20
      BEP20
      POLYGON
      ARBITRUM
      OPTIMISM
      BASE
      TON
      AVAX
      SOL
      PLASMA
    ].freeze

    PAYMENT_CHANNEL_NETWORKS = WITHDRAWAL_NETWORKS
    DEPOSIT_ONLY_NETWORKS = %w[NEAR SUI].freeze

    # Canonical 9 Paymos invoice lifecycle statuses.
    module InvoiceStatus
      AWAITING_CLIENT = "awaiting_client"
      AWAITING_PAYMENT = "awaiting_payment"
      CONFIRMING = "confirming"
      UNDERPAID_WAITING = "underpaid_waiting"
      PAID = "paid"
      PAID_OVER = "paid_over"
      UNDERPAID = "underpaid"
      EXPIRED = "expired"
      CANCELLED = "cancelled"

      ALL = [
        AWAITING_CLIENT,
        AWAITING_PAYMENT,
        CONFIRMING,
        UNDERPAID_WAITING,
        PAID,
        PAID_OVER,
        UNDERPAID,
        EXPIRED,
        CANCELLED
      ].freeze
    end

    INVOICE_STATUSES = InvoiceStatus::ALL

    # Canonical 18 Paymos webhook event types:
    # 9 invoice + 3 payment channel + 6 withdrawal (refunds deliver via withdrawal.* with type="refund").
    INVOICE_WEBHOOK_EVENTS = %w[
      invoice.awaiting_payment
      invoice.confirming
      invoice.underpaid_waiting
      invoice.paid
      invoice.paid_over
      invoice.underpaid
      invoice.expired
      invoice.cancelled
      invoice.paid_late
    ].freeze

    PAYMENT_CHANNEL_WEBHOOK_EVENTS = %w[
      payment_channel.deposit.confirming
      payment_channel.deposit.confirmed
      payment_channel.deposit.reorged
    ].freeze

    WITHDRAWAL_WEBHOOK_EVENTS = %w[
      withdrawal.created
      withdrawal.processing
      withdrawal.completed
      withdrawal.failed
      withdrawal.cancelled
      withdrawal.completion_rewound
    ].freeze

    WEBHOOK_EVENTS = (
      INVOICE_WEBHOOK_EVENTS +
      PAYMENT_CHANNEL_WEBHOOK_EVENTS +
      WITHDRAWAL_WEBHOOK_EVENTS
    ).freeze

    HTTP_ERROR_CATEGORIES = {
      400 => "validation",
      401 => "authentication",
      403 => "permission",
      404 => "not_found",
      409 => "conflict",
      410 => "gone",
      429 => "rate_limit",
      500 => "server",
      503 => "unavailable"
    }.freeze

    HTTP_STATUS_TITLES = {
      400 => "Bad Request",
      401 => "Unauthorized",
      403 => "Forbidden",
      404 => "Not Found",
      405 => "Method Not Allowed",
      409 => "Conflict",
      410 => "Gone",
      413 => "Payload Too Large",
      415 => "Unsupported Media Type",
      422 => "Unprocessable Content",
      429 => "Too Many Requests",
      500 => "Internal Server Error",
      502 => "Bad Gateway",
      503 => "Service Unavailable",
      504 => "Gateway Timeout"
    }.freeze

    module_function

    def stablecoin?(currency)
      currency.is_a?(String) && STABLECOINS.include?(currency)
    end

    def gold_backed_asset?(currency)
      currency.is_a?(String) && GOLD_BACKED_ASSETS.include?(currency)
    end

    def crypto_currency?(currency)
      currency.is_a?(String) && CRYPTO_CURRENCIES.include?(currency)
    end

    def fiat_currency?(currency)
      currency.is_a?(String) && FIAT_MINOR_UNITS.key?(currency)
    end

    def supported_currency?(currency)
      currency.is_a?(String) && SUPPORTED_CURRENCY_MINOR_UNITS.key?(currency)
    end

    def currency_minor_units(currency)
      return nil unless currency.is_a?(String)

      SUPPORTED_CURRENCY_MINOR_UNITS[currency]
    end

    def deposit_network?(network)
      network.is_a?(String) && DEPOSIT_NETWORKS.include?(network)
    end

    def withdrawal_network?(network)
      network.is_a?(String) && WITHDRAWAL_NETWORKS.include?(network)
    end

    def payment_channel_network?(network)
      withdrawal_network?(network)
    end

    def deposit_only_network?(network)
      network.is_a?(String) && DEPOSIT_ONLY_NETWORKS.include?(network)
    end

    def invoice_status?(status)
      status.is_a?(String) && INVOICE_STATUSES.include?(status)
    end

    def webhook_event?(event_type)
      event_type.is_a?(String) && WEBHOOK_EVENTS.include?(event_type)
    end

    def http_error_category(status_code)
      return nil unless status_code.is_a?(Integer)

      HTTP_ERROR_CATEGORIES[status_code]
    end
  end
end
