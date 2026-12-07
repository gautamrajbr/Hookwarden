# Architecture

One TypeScript codebase, one container image, one Postgres database. A process runs one or more
**roles** (`HOOKWARDEN_ROLE`):

| Role        | Runs                                                                                                          | Scale                                                        |
| ----------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `api`       | Ingest (`/in/:slug`), operator API (`/api/v1`, OpenAPI at `/api/v1/openapi.json`), server-rendered UI (`/ui`) | Stateless; any number behind a load balancer.                |
| `worker`    | Delivery engine                                                                                               | Any number; lease fencing keeps it safe.                     |
| `scheduler` | Gap detector, flow discovery, alerts, retention (tasks), invariant checker loop                               | Any number; each task runs on exactly one replica at a time. |
| `all`       | Everything                                                                                                    | Small installs and development.                              |

Every role serves `/healthz` (process up) and `/readyz` (database, migrations, and the loops it
runs). Metrics are served on a separate port.

```mermaid
flowchart LR
  PSP[Payment provider] -- webhook --> IN[/in/:slug\nverify HMAC on raw bytes/]
  IN -- one transaction --> EV[(events + delivery_jobs)]
  IN -- 202 after commit --> PSP
  EV --> W[Delivery workers\nSKIP LOCKED + lease + fencing]
  W -- signed, retried --> APP[Your app]
  APP -- checkpoints --> API[/api/v1/]
  GAP[Gap detector] -- GET only --> PSPAPI[PSP read API]
  GAP -- missing → recovered event --> EV
  ENG[Invariant engine] -- read-only probes --> DB[(App DB)]
  ENG --> PSPAPI
  ENG --> PARTNER[Partner API]
  ENG --> EV
  ENG -- violations --> AL[Alerts / remediation]
  AL -- internal events --> EV
```

## Data flow

### Ingest: commit before acknowledge

1. Look up the endpoint (short cache), enforce the body limit and the per-IP rate limit.
2. Verify the signature on the **raw bytes** with the provider adapter (Razorpay, Stripe, GitHub,
   Standard Webhooks, generic HMAC). Rotation keeps the previous secret valid. Failures are recorded
   in `rejected_requests` (7 days).
3. Derive the dedupe key. For PSP events it is the natural key (`payment.captured:pay_123`), so a
   provider resend, a duplicate, and a recovered event are all the same event.
4. One transaction: insert the event (`on conflict do nothing`) plus one delivery job per enabled
   destination, then `NOTIFY delivery_wakeup`.
5. Answer `202` (new) or `200` (duplicate) **only after commit**. Any failure answers `503` with
   `Retry-After`, never 2xx, so the provider keeps the event.

### Delivery: at least once, fenced

- Workers claim due jobs with `FOR UPDATE SKIP LOCKED`, set a lease (`timeout × 2 + 10 s`) and a
  fresh `lease_id`, and wake on `NOTIFY` (polling is only a fallback).
- Results are written only `where lease_id = <mine>`. A worker that stalled past its lease (GC
  pause, frozen VM) finds its update matching zero rows and discards the result. The attempt is
  logged as `lease_lost`.
- Each destination has backoff with jitter, `Retry-After`, `max_in_flight`, and a circuit breaker
  (closed → open → half-open probe, with growing cooldown). While open, jobs wait without spending
  attempts. Exhausted or permanent failures go to the DLQ, and operators can replay them, singly or
  in bulk.
- Outbound requests: Standard Webhooks signature, no redirects, hard timeout, DNS pinned to the
  address that passed the SSRF check, response capped at 4 KiB.

### Gap detector: reconcile against the provider

A scheduled reconciler per PSP connection (read-only API key, rate budget with adaptive throttle on
429):

- It walks `[now − lookback, now − settle]` in half-open windows and lists payments and refunds.
  From each entity's **current** state it derives which webhooks the provider must have sent
  (`payment.captured`, `refund.processed`, …) and compares them with the inbox by natural key.
- Missing events become `gap_findings`. With auto-recover (or operator approval), a `recovered`
  event is injected into the normal delivery pipeline. Because it shares the natural key, a late
  real webhook is a duplicate, not a second delivery.
- The cursor advances only after a window is fully processed, so a crash re-sweeps (idempotent).
  Full re-check passes catch late state changes on old payments.
- If many payments exist but almost no webhooks arrived, "webhooks look disabled" fires an alert.
  Providers sometimes disable a failing webhook silently.

### Invariant engine

- **Discovery:** each active flow's anchor query runs over a sliding window with overlap. Each new
  anchor creates a `flow_instance` (unique per flow and anchor key).
- **Checking:** due instances are claimed with `SKIP LOCKED` and a lease. Probes run, the pure
  `evaluateInstance` computes the new step states, and results commit only if the lease is still
  held. Evidence is written only when something changes.
- **Violations:** opened when a step fails past its deadline. Closed as `auto_resolved`,
  `acknowledged`, `remediated` or `instance_closed`.
- **Alerts:** a reconciler. Each pass computes the desired set of open alerts (violations, gaps,
  webhooks disabled, DLQ, probe health) and diffs it against the `alerts` table: fire new ones,
  remind after `ALERT_REPEAT_HOURS`, resolve the rest. Messages go out as internal events through
  the delivery engine (signed webhooks or Slack), so they get retries and a DLQ for free.
- **Remediation:** proposals for declared actions, two-person approval, delivery as a signed
  internal event with an idempotency key.

## Why these choices

The ADRs explain the main trade-offs:

- [0001 Postgres is the only datastore and queue](adr/0001-postgres-only.md)
- [0002 The reconciler is read-only](adr/0002-read-only-reconciler.md)
- [0003 Natural-key dedupe](adr/0003-natural-key-dedupe.md)
- [0004 No automatic fixes](adr/0004-no-auto-fix.md)

## Code map

| Path                            | What                                                                           |
| ------------------------------- | ------------------------------------------------------------------------------ |
| `src/ingest`                    | `/in/:slug`, provider adapters, atomic persist                                 |
| `src/delivery`                  | claim/finish SQL, worker, sender (SSRF, pinned DNS), backoff, circuit, signing |
| `src/gaps`                      | PSP client + rate budget, expected-event derivation, sweeper                   |
| `src/flows`                     | schema, templates, probes, pure evaluator, engine (discovery, checker)         |
| `src/alerts`, `src/remediation` | alert reconciler and channels, remediation workflow                            |
| `src/api`, `src/ui`, `src/auth` | operator API (zod + OpenAPI), server-rendered UI, tokens/sessions/RBAC         |
| `src/crypto`                    | AES-256-GCM secret box, key providers (local, OCI Vault), rotation             |
| `src/scheduler`                 | leased periodic tasks                                                          |
| `src/observability`             | pino logs, Prometheus metrics, OpenTelemetry tracing                           |
| `sandbox/`                      | mock PSP, mock shop, flaky 3PL, the shared "world" for sandbox/demo/E2E        |
| `migrations/`                   | forward-only SQL migrations (advisory-locked runner)                           |
