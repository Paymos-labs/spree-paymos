# Changelog

All notable changes to `spree_paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this gem adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce strict environment (`live` vs `sandbox`) isolation and strict boolean `is_test` checks across `Spree::Gateway::Paymos`, `WebhookRackApp`, and standalone `on_event` callbacks (failing closed with HTTP 403 on cross-environment events).

## [1.0.0] - 2026-12-19

### Added

- Initial production release of `spree_paymos` for Spree Commerce 5 and standalone Ruby `>= 3.1`.
- Hardened zero-dependency stdlib HTTP/HTTPS client (`SpreePaymos::Client`) locked to `https://api.paymos.io` with TLS 1.2+, redirect blocking, monotonic wall-clock deadlines, and bounded streaming response caps.
- Canonical Paymos HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{signature}` and `X-Request-Timestamp`), RFC 3986 encode-before-sort query canonicalization, empty-body `""` hashing, and multi-pass route-vs-role/environment validation.
- Strict Hosted Checkout `payment_url` allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) validated on both invoice creation and retrieval.
- Constant-time non-short-circuiting `X-Webhook-Signature` verification with dual-secret rotation (`webhook_secret` + `previous_webhook_secret`), configurable replay tolerance (`0..86400s`), RFC 9110 header checks, and depth/duplicate-key-checked JSON envelope parsing.
- Rack 2/3 RFC 9457 `ProblemDetails` webhook endpoint (`SpreePaymos::WebhookRackApp`) with bounded `1 MiB` streaming body reads, uniform `401 invalid_signature` responses (no secret-presence oracle), anti-confusion binding checks, and thread-safe LRU+TTL event deduplication.
- `Spree::Gateway::Paymos` and `SpreePaymos::Engine` auto-registration for Spree Commerce 5 with `create_invoice_for_order`, `cancel_invoice`, `void`/`cancel`, and server-calculated `credit` refunds.
- Strictly linear `O(N)` fail-closed secret redactor (`SpreePaymos::Redactor`) defeating multi-pass escape obfuscation, auth-scheme smuggling, and quadratic DoS inputs.
- Full 20/20 Paymos SDK conformance vector test suite and ready-to-submit Spree integration guide (`docs/spree-paymos.mdx`).
