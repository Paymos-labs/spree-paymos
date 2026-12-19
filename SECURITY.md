# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** (or via GitHub Private Vulnerability Reporting on `Paymos-labs/spree-paymos`). Do not open public GitHub issues for suspected security defects.

Include:

- Affected `spree_paymos` and Ruby / Spree Commerce versions.
- Reproduction steps or a minimal proof of concept.
- Impact assessment.

We acknowledge security reports within 2 business days and coordinate disclosure with reporters.

## Built-in Security Controls

- **Single locked API origin:** All live and sandbox Merchant API traffic targets `https://api.paymos.io` over TLS 1.2+ with peer certificate and hostname verification. HTTP redirects (`3xx`) are never followed.
- **Strict Hosted Checkout URL allowlist:** `payment_url` responses on both `create_invoice` and `get_invoice` are allowlisted exclusively to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Centralized key-role and environment enforcement:** Payment keys (`pk_*`), Payout keys (`rk_*`), Sandbox keys (`*_test_*`), and unsigned `/v1/time` probes are validated on both raw lowercase and multi-pass percent-decoded paths, rejecting matrix parameters (`;`) and widget keys (`wgt_*`).
- **Constant-time dual-secret webhook verification:** `X-Webhook-Signature` is verified across all `(secret, v1)` pairs using `OpenSSL.fixed_length_secure_compare` without early exit, rejecting alias headers, duplicate headers, replay timestamps outside `0..86400s`, and payloads exceeding `1 MiB` before full buffering.
- **RFC 9457 `ProblemDetails` without secret oracles:** Webhook errors return `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Server misconfiguration and invalid signatures return identical `401 invalid_signature` responses.
- **Linear-time `O(N)` fail-closed redaction:** Credentials, `HMAC-SHA256`/`Bearer`/`Basic` tokens, and `v1=` hex signatures are scrubbed across up to 6 escape-decoding passes before logging or exception formatting.
