# `spree_paymos` — Paymos Payment Gateway for Spree Commerce 5

Official Ruby gem integrating [Paymos](https://paymos.io) crypto payments into **Spree Commerce 5** (and standalone Ruby `>= 3.1` applications with zero external runtime dependencies).

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset kept separately in the Paymos ledger:

- **5 supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA` (**11 withdrawal and Payment Channel networks** — `NEAR` and `SUI` are deposit-only).
- **45 ISO 4217 fiat invoicing currencies** (`JPY`, `KRW`, `VND`, `CLP` at 0 decimals; `BHD`, `KWD` at 3 decimals; 39 currencies at 2 decimals).
- **Transparent pricing:** **1.0%** standard processing fee per settled incoming transfer (configurable `0–100%` payer pass-through; **0.3%** reduced rate available on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Self-serve onboarding:** Start testing in Sandbox and go live in Production with no KYC or KYB gating at sign-up.

## Installation

Add `spree_paymos` to your Spree Commerce 5 application's `Gemfile`:

```ruby
gem "spree_paymos", "~> 1.0"
```

Run `bundle install` and restart your Rails server. When `Rails::Engine` and `Spree::Gateway` are loaded, `SpreePaymos::Engine` automatically registers `Spree::Gateway::Paymos` in `config.spree.payment_methods`.

## Configuration in Spree Commerce 5

1. Sign in to the Paymos Merchant Dashboard ([Overview](https://paymos.io/docs/overview)) and create a project (`prj_*`).
2. Generate a Payment API key (`pk_test_*` / `sk_test_*` for Sandbox, or `pk_live_*` / `sk_live_*` for Production). Both environments share the single canonical API host `https://api.paymos.io`.
3. Create a webhook endpoint pointing to your Spree store (for example `https://store.example.com/webhooks/paymos`) and copy the signing secret (`whsec_*`).
4. In Spree Admin, open **Settings → Payments → New Payment Method**, select **`Spree::Gateway::Paymos`**, and configure:
   - `project_id` — Paymos project ID (`prj_*`)
   - `api_key` — Paymos Payment key (`pk_test_*` or `pk_live_*`)
   - `api_secret` — Paymos Payment secret (`sk_test_*` or `sk_live_*`)
   - `webhook_secret` — Primary webhook signing secret (`whsec_*`)
   - `previous_webhook_secret` — Optional previous secret during zero-downtime secret rotation
   - `webhook_tolerance_seconds` — Replay window in seconds (`0..86400`, default `300`)
   - `customer_fee_percent` — Percentage of processing fee passed to the payer (`0..100`, default `0`)

## Usage

### Creating a Hosted Checkout Invoice for a Spree Order

```ruby
gateway = Spree::PaymentMethod.find_by!(type: "Spree::Gateway::Paymos")

invoice = gateway.create_invoice_for_order(order, payment: payment)
# Strictly validated against https://checkout.paymos.io/invoice/{id}
# and https://pay.paymos.io/i/{id}
redirect_to invoice["payment_url"], allow_other_host: true
```

### Cancelling an Unpaid Invoice or Issuing a Server-Calculated Refund

```ruby
# Cancel an unpaid invoice (sends POST /v1/invoices/{id}/cancel with required reason)
gateway.cancel(payment.response_code, payment)

# Server-calculated full or overpayment refund (POST /v1/refunds)
# Paymos calculates the amount and destination sender address server-side.
gateway.credit(payment.display_amount.cents, payment.response_code, mode: "full")
```

### Mounting the RFC 9457 Webhook Endpoint

Mount `SpreePaymos::WebhookRackApp` in `config/routes.rb` (compatible with Rack 2 & Rack 3, enforces `1 MiB` bounded streaming reads, constant-time dual-secret `X-Webhook-Signature` verification, RFC 9110 header validation, fail-closed strict boolean `is_test` & active-environment isolation, and uniform `401 invalid_signature` RFC 9457 `ProblemDetails` responses). Always pass `api_key:` (or `expected_is_test:`) and `project_id:` so sandbox deliveries cannot settle live payments:

```ruby
# config/routes.rb
paymos_webhook_app = SpreePaymos::WebhookRackApp.new(
  webhook_secret: -> { ENV["PAYMOS_WEBHOOK_SECRET"] },
  previous_webhook_secret: -> { ENV["PAYMOS_PREVIOUS_WEBHOOK_SECRET"] },
  project_id: -> { ENV["PAYMOS_PROJECT_ID"] },
  api_key: -> { ENV["PAYMOS_API_KEY"] },
  payment_finder: ->(invoice_id, _external_order_id) {
    Spree::Payment.find_by(response_code: invoice_id)
  },
  refund_finder: ->(withdrawal_id, _invoice_id, _external_order_id) {
    Spree::Refund.find_by(transaction_id: withdrawal_id)
  }
)

mount paymos_webhook_app => "/webhooks/paymos"
```

### Standalone Paymos Merchant API v1 Client

`spree_paymos` has zero runtime dependencies outside Ruby's stdlib, so you can also use `SpreePaymos::Client` directly in background workers or scripts:

```ruby
require "spree_paymos"

# Unsigned public time check (GET /v1/time)
server_time = SpreePaymos::Client.fetch_server_time

# Payment client (pk_test_* or pk_live_*)
payment_client = SpreePaymos::Client.new(
  api_key: ENV.fetch("PAYMOS_PAYMENT_KEY"),
  api_secret: ENV.fetch("PAYMOS_PAYMENT_SECRET"),
  project_id: ENV.fetch("PAYMOS_PROJECT_ID")
)

invoice = payment_client.create_invoice(
  amount: "47.00",
  currency: "USD",
  external_order_id: "R123456789"
)

# Payout client (rk_test_* or rk_live_*) for balances and withdrawals
payout_client = SpreePaymos::Client.new(
  api_key: ENV.fetch("PAYMOS_PAYOUT_KEY"),
  api_secret: ENV.fetch("PAYMOS_PAYOUT_SECRET")
)

balances = payout_client.get_balances # => [{"currency" => "USDT", "available" => "..."}]
```

## Documentation & Links

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks & Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- Ready-to-submit Spree Commerce integration guide: [`docs/spree-paymos.mdx`](docs/spree-paymos.mdx)

## Development & Testing

```bash
RUBYOPT="-w" ruby -Ilib test/run_all.rb
RUBYOPT="-w" bundle exec rake test
gem build spree_paymos.gemspec
```

## License

MIT — © 2026 Paymos Labs (`support@paymos.io`).
