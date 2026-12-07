# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break).

## [Unreleased]

First public version (to be tagged 0.1.0).

### Added

- **Webhook inbox:** `/in/:slug` with signature checks on raw bytes (Razorpay, Stripe, GitHub,
  Standard Webhooks, generic HMAC; secret rotation). Events are committed before acknowledging.
  Natural-key, provider-id or payload-hash dedupe. Per-IP rate limits and per-endpoint body limits.
- **Delivery engine:** Postgres `SKIP LOCKED` queue with leases and fencing tokens, `LISTEN/NOTIFY`
  wake-ups, Standard Webhooks signing, backoff with jitter, `Retry-After`, per-destination
  concurrency, circuit breaker, DLQ, replay (to a destination or a custom URL), and SSRF protection
  with pinned DNS.
- **Gap detector:** read-only Razorpay sweeps with a rate budget and adaptive 429 throttle. Missing
  events become findings and can be recovered automatically or by an operator. Also detects
  "webhooks look disabled".
- **Invariant engine:** versioned YAML flows, read-only probes (Postgres, Razorpay, HTTP,
  Hookwarden inbox, checkpoints), assertions including money parity, grace windows, `watch` steps,
  blind-spot `manual_check`, evidence timelines, and violations that resolve themselves.
- **Alerts and remediation:** Slack and signed-webhook channels, with fire/remind/resolve handled
  by a reconciler. Remediations are proposed, then approved under the two-person rule, then sent
  as signed requests with an idempotency key.
- **Operator accounts:** username + password sign-in for the UI (scrypt hashes, account lockout,
  per-IP login rate limit, sessions revoked on password change), a change-password page, and
  `hookwarden user create|set-password|role|disable|enable|unlock|list`.
- **Operator surface:** REST API with OpenAPI 3.1, server-rendered UI (strict CSP, CSRF), CLI,
  token RBAC (viewer, operator, admin, reporter), audit log.
- **Observability:** Prometheus metrics on a separate port, OpenTelemetry traces across the
  durable queue, Grafana dashboard, alert rules, runbooks.
- **Sandbox and tests:** mock PSP, shop and 3PL; `npm run demo`, `npm run sandbox`; E2E
  fault-injection scenarios E1–E12; load benchmark.
- **Operations:** retention task, `keys generate|rotate`, `oci-vault` key provider (envelope
  encryption).
- **Deployment:** distroless non-root image, Docker Compose, a release workflow (multi-arch GHCR,
  SBOM, provenance), CodeQL, Trivy, Dependabot, and Terraform for OCI.
