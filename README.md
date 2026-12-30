<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg" />
    <img src="docs/images/banner-light.svg" width="100%" alt="Hookwarden: checks that every order and payment really went through" />
  </picture>
</h1>

**Production invariants as code.**

Unit tests check your code before deploy. Hookwarden checks reality after deploy.

[![CI](https://github.com/gautamrajbr/Hookwarden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gautamrajbr/Hookwarden/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gautamrajbr/Hookwarden/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gautamrajbr/Hookwarden/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Node.js 24](https://img.shields.io/badge/node-24-339933?logo=nodedotjs&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![PostgreSQL only](https://img.shields.io/badge/PostgreSQL-only-4169E1?logo=postgresql&logoColor=white)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Tech stack](#tech-stack) ·
[Guarantees](#guarantees-and-the-tests-behind-them) · [Docs](#documentation)

<br />

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/evidence-timeline-light.png" />
  <img src="docs/images/evidence-timeline.png" width="900" alt="Evidence timeline of one order: five steps, one violation that was remediated after two-person approval, and every probe result" />
</picture>

</div>

## What it is

You declare the business rules your systems must always satisfy, for example _"every paid order has
a supplier order within 15 minutes, and the money matches"_. Hookwarden checks them continuously
across your database, your payment provider and your partners' APIs:

- **Grace windows**, so normal async lag is not an alarm.
- **An evidence timeline** behind every verdict: what was probed, when, and what came back.
- **Fixes only through human-approved, signed requests** to your app. Nothing is changed
  automatically.

To make sure it never judges on incomplete data, it also includes a **reliable webhook inbox that
notices when webhooks are missing** and recovers them from the provider's API.

One TypeScript service, one Postgres database. No Redis, no Kafka, no SaaS.

## The failures it catches

| Failure in production                                                   | What Hookwarden does                                                                                                                                                             |
| ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Your app is down when webhooks arrive                                   | Stores every webhook **before** acknowledging, then delivers with retries, backoff, circuit breaking and a DLQ with replay.                                                      |
| The provider **silently disables** your webhook after repeated failures | The gap detector compares the provider's API with what arrived, alerts "webhooks look disabled", and re-injects the missing events.                                              |
| Handler crashes after the payment but before the supplier call          | The `supplier_order_placed` step violates after its grace window. An operator proposes the fix the flow declares, another admin approves, and your app performs it idempotently. |
| Supplier answers `200 OK`, then loses the order                         | Partner API probe: exactly those orders violate `supplier_confirmed`.                                                                                                            |
| A refund made in the provider dashboard (nobody told the shop)          | A watched money-parity step breaks _after_ it had passed, and is reported as such.                                                                                               |
| Shipping takes 40 h against a 48 h promise                              | Nothing. That is lag, not a failure.                                                                                                                                             |

## Quick start

```sh
git clone https://github.com/gautamrajbr/Hookwarden.git && cd Hookwarden
npm install
npm run demo
```

The demo runs the whole world on your machine (embedded Postgres, no Docker): Hookwarden, a mock
payment provider, a mock shop and a flaky mock fulfilment partner. It uses a simulated clock, so
grace windows of minutes pass instantly.

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/demo-dark.svg" />
  <img src="docs/images/demo-light.svg" width="100%" alt="Real output of npm run demo: webhooks survive an outage, five missing webhooks are found and recovered, a crashed order is fixed after approval, and an outside refund is noticed" />
</picture>
</p>

<details>
<summary><b>Full demo output as text</b></summary>

```
1. A normal order
   ✓ order ord_08ba66523a: payment captured, webhook delivered, supplier order placed
   payment_captured=ok  webhook_received=ok  supplier_order_placed=ok  supplier_confirmed=ok  shipped=in_flight

2. The shop goes down while 50 customers pay
   ✓ every webhook was acknowledged to the PSP only after it was committed to Postgres
   shop processed 0 of them so far; deliveries are retrying with backoff
   ✓ shop is back: all delivered; it processed each one once (duplicates it had to skip: 0)

3. The PSP silently stops sending webhooks
   5 customers paid; the shop heard nothing
   ✓ gap detector compared the PSP's records with the inbox: 5 webhooks never arrived
   ✓ recovered events delivered to the shop (marked x-hookwarden-source: recovered): 5

4. The shop acknowledges a webhook, then crashes before telling the supplier
   16 minutes later (the step has a 15 minute grace window)…
   ✓ violation: supplier_order_placed — supplier_order_id is empty (deadline passed 60s ago)
   the operator cannot approve it themselves (HTTP 403); an admin does
   ✓ shop re-placed the supplier order; violation closed as "remediated"

5. Someone refunds a payment from the PSP dashboard; the shop never hears of it
   ✓ watched invariant broke: payment_captured — net captured 0, expected 54900 (diff -54900)
     (held before; broke after it was satisfied)
```

</details>

Afterwards the UI stays up at `http://127.0.0.1:8080/ui`. The demo prints a username and password to sign in with.

| Goal                                      | Command                                                                |
| ----------------------------------------- | ---------------------------------------------------------------------- |
| Guided demo (above)                       | `npm run demo`                                                         |
| Live traffic, break things yourself       | `npm run sandbox`                                                      |
| Same, plus Prometheus, Grafana and Jaeger | `docker compose -f docker-compose.sandbox.yml up`                      |
| Production on one host                    | `cp .env.example .env` (set keys), then `docker compose up -d --build` |
| Oracle Cloud                              | [docs/deploy-oci.md](docs/deploy-oci.md) (Terraform)                   |
| Development                               | `npm run db:dev` (embedded Postgres), `npm run migrate`, `npm run dev` |

Then connect a provider with the CLI:

```sh
hookwarden user create --username me --role admin    # UI sign-in; prints a generated password once
hookwarden endpoint create --slug razorpay-live --provider razorpay --secret-env RZP_WEBHOOK_SECRET
hookwarden destination add --endpoint razorpay-live --url https://app.example.com/webhooks
hookwarden flow upload examples/flows/order_fulfillment.yaml --activate
```

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/dashboard.png" alt="Dashboard: open violations, gaps, delivery queue health" /></td>
    <td width="50%"><img src="docs/images/gaps.png" alt="Gaps: webhooks the provider sent according to its API but that never arrived, and their recovery" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Dashboard</b>: reconciliation and delivery health at a glance</sub></td>
    <td align="center"><sub><b>Gaps</b>: webhooks that never arrived, found from the provider's API and recovered</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/login.png" alt="Sign-in page: username and password, or an API token" /></td>
    <td width="50%"><img src="docs/images/account.png" alt="Account page with change-password form" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Sign in</b>: scrypt-hashed passwords, lockout, rate limit</sub></td>
    <td align="center"><sub><b>Account</b>: change password; other sessions are signed out</sub></td>
  </tr>
</table>

The UI is server-rendered HTML with no JavaScript and a strict Content Security Policy. It follows
your system's light or dark theme.

## How it works

```mermaid
flowchart LR
  PSP[Payment provider] -- webhook --> IN[Ingest\nverify HMAC · commit · then 2xx]
  IN --> Q[(Postgres\nevents + jobs)]
  Q --> W[Workers\nSKIP LOCKED · leases · fencing]
  W -- signed, retried --> APP[Your app]
  GAP[Gap detector] -- read-only API --> PSP
  GAP -- recovered events --> Q
  ENG[Invariant engine] -- read-only probes --> APPDB[(Your DB)] & PSP & PARTNER[Partner API] & Q
  ENG -- violations --> OPS[Alerts · approved remediation]
  OPS -- signed request --> APP
```

1. **Ingest:** verify the signature on the raw bytes, commit the event and its delivery jobs in one
   transaction, and only then answer `2xx`. A database failure answers `503`, so the provider
   retries.
2. **Deliver:** workers claim jobs with `FOR UPDATE SKIP LOCKED`, hold a lease, and write results
   only while they still own the lease (fencing). Standard Webhooks signatures, backoff with
   jitter, circuit breaker, DLQ.
3. **Find gaps:** a read-only sweeper lists the provider's payments and refunds, derives which
   webhooks must exist, and recovers the missing ones under the same natural key, so a late real
   webhook is a duplicate rather than a second delivery.
4. **Check invariants:** each flow's anchor query discovers new entities, probes check every step
   against its grace window, and changes are written to an evidence timeline.
5. **Act:** violations raise alerts (Slack or signed webhooks). Fixes are proposed, approved by a
   second person, and executed by your app with an idempotency key.

A flow is a versioned YAML file:

```yaml
name: order_fulfillment
sources:
  store: { type: postgres, dsnEnv: STORE_DB_READONLY_URL } # SELECT-only user, READ ONLY tx
  razorpay: { type: razorpay, connection: rzp-live } # GET-only API key
anchor:
  source: store
  query: select id::text as key, razorpay_order_id, net_paid_paise, created_at as started_at
    from orders where created_at >= $1 and created_at < $2
steps:
  - key: payment_captured
    graceWindow: 2m
    severity: critical
    watch: true # keep checking: a later refund breaks it
    probe:
      { source: razorpay, op: order_payments, params: { orderId: '{{anchor.razorpay_order_id}}' } }
    assert: { money_parity: { expected: '{{anchor.net_paid_paise}}' } }
  - key: supplier_order_placed
    after: [payment_captured]
    graceWindow: 15m
    probe:
      {
        source: store,
        query: select supplier_order_id from orders where id = $1,
        params: ['{{anchor.key}}'],
      }
    assert: { not_null: supplier_order_id }
    remediations: [{ action: retry_supplier_order }]
```

Full example: [examples/flows/order_fulfillment.yaml](examples/flows/order_fulfillment.yaml).
Reference: [docs/flows.md](docs/flows.md). Architecture: [docs/architecture.md](docs/architecture.md).

## Tech stack

| Layer                  | Choice                                                                                 | Why                                                                                                                                                        |
| ---------------------- | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Language & runtime     | **TypeScript** (strict, `erasableSyntaxOnly`) on **Node.js 24**                        | Native type stripping: `.ts` runs directly in dev and tests, `tsc` only for the image                                                                      |
| HTTP                   | **Fastify 5**                                                                          | Raw-body access for HMAC verification, low overhead, hooks for auth and CSP                                                                                |
| Datastore & queue      | **PostgreSQL 17/18** via `pg`                                                          | One system for state, queue (`SKIP LOCKED`), wake-ups (`LISTEN/NOTIFY`) and leader leases (advisory locks). See [ADR 0001](docs/adr/0001-postgres-only.md) |
| Validation & API       | **zod 4**, generated **OpenAPI 3.1**                                                   | One schema validates requests and documents the API                                                                                                        |
| Outbound HTTP          | **undici** with pinned DNS                                                             | SSRF checks on the resolved IP, no DNS rebinding, no redirects                                                                                             |
| Crypto                 | Node `crypto`: AES-256-GCM, HMAC-SHA256; **OCI Vault** (optional)                      | Envelope encryption of stored secrets; Standard Webhooks signing                                                                                           |
| Observability          | **pino**, **prom-client**, **OpenTelemetry**                                           | JSON logs with redaction, Prometheus metrics, traces across the durable queue                                                                              |
| Operator UI            | Server-rendered HTML + CSS                                                             | No frontend build, no JavaScript, `default-src 'none'` CSP                                                                                                 |
| CLI                    | **commander**                                                                          | `hookwarden migrate`, tokens, endpoints, flows, keys                                                                                                       |
| Testing                | **vitest** + **embedded-postgres**                                                     | 300+ unit and integration tests and 12 fault-injection E2E scenarios on real Postgres                                                                      |
| Quality & supply chain | ESLint (`strictTypeChecked`), Prettier, CodeQL, Trivy, Dependabot                      | Every PR is linted, type-checked, tested, scanned                                                                                                          |
| Delivery               | **Docker** (distroless, non-root), Compose, **Terraform** (OCI), GitHub Actions → GHCR | Multi-arch images with SBOM and build provenance                                                                                                           |

## Guarantees, and the tests behind them

Each claim below is a scenario in `npm run test:e2e`, run in CI against real Postgres (no mocks
for locking or transactions).

| Guarantee                                                                                                                | Scenario |
| ------------------------------------------------------------------------------------------------------------------------ | -------- |
| No 2xx to a provider without a committed write; a DB failure is `503`, so the provider retries                           | E10      |
| At-least-once delivery through a 200-webhook outage of your app, with 0 DLQ                                              | E1       |
| A worker that stalls past its lease cannot overwrite the result of the worker that took over                             | E2       |
| 20 concurrent copies of one webhook → one event, one delivery                                                            | E3       |
| Exhausted retries land in the DLQ; operators replay them                                                                 | E4       |
| Disabled provider webhooks are detected and the missing events are recovered; a late real webhook is not delivered twice | E5       |
| Ack-then-crash → violation → two-person approved remediation → closed as `remediated`                                    | E6       |
| Exactly the orders a partner silently dropped are flagged                                                                | E7       |
| An out-of-band refund breaks a watched invariant                                                                         | E8       |
| A 429 storm on the provider API slows the sweep without losing a gap; never a non-GET request                            | E9       |
| Metadata-IP SSRF and DNS rebinding are blocked at delivery time                                                          | E11      |
| Lag within the grace window is never a violation                                                                         | E12      |

Delivery is **at least once**. Receivers dedupe on the stable `webhook-id`
([integration guide](docs/integration-guide.md), with verification code for Node, Python and Go).

On a laptop, one process measured about 700–860 durable ingests/s and about 1,100 deliveries/s
([benchmarks](docs/benchmarks.md)).

## Compared with

| Tool                                           | Great at                                  | What Hookwarden adds                                                                |
| ---------------------------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------- |
| Webhook gateways (Svix, Hookdeck, Convoy)      | Reliable delivery of webhooks that arrive | Noticing webhooks that **never arrived**, and checking what happened after delivery |
| Durable execution / outbox (Temporal, Inngest) | Making your own code run to completion    | Checking state your code doesn't control: provider, partners, manual edits          |
| Observability (Prometheus, Datadog, Sentry)    | Metrics, logs, errors                     | Business rules across systems, with grace windows and per-entity evidence           |
| Finance reconciliation tools                   | Settlement and books at period close      | Operational checks within minutes, per order                                        |

Hookwarden is not a ledger, not a workflow engine and not a hosted service. It doesn't fix things
on its own, and it is not built for millions of events per second
([ADR 0001](docs/adr/0001-postgres-only.md)).

## Project layout

```
src/
  ingest/        /in/:slug, provider signature adapters, commit-before-ack
  delivery/      SKIP LOCKED worker, leases + fencing, signing, SSRF-safe sender, circuit breaker
  gaps/          provider client with rate budget, expected-event derivation, sweeper
  flows/         flow schema, probes, pure evaluator, discovery + checker engine
  alerts/        alert reconciler, Slack and webhook channels
  remediation/   propose → approve → signed delivery
  api/ ui/ auth/ operator REST API (OpenAPI), server-rendered UI, tokens and RBAC
  crypto/        AES-256-GCM secret box, key providers (local, OCI Vault), rotation
  observability/ logs, metrics, tracing
sandbox/         mock PSP, shop and 3PL; demo and sandbox entry points
test/            unit, integration and E2E suites
deploy/          Grafana/Prometheus config, Terraform for OCI
```

## Status

Pre-1.0. Built milestone by milestone, with tests at each step
([implementation plan](implementation_plan.md)).

Not built yet:

- **Payment providers.** Inbound signature checks support Razorpay, Stripe, GitHub, Standard
  Webhooks and generic HMAC. Gap detection and payment probes support **Razorpay only**, so far
  tested against a Razorpay-compatible mock rather than the live API.
- **Email alerts.** There is no email channel yet. Use Slack, or a signed webhook into your mailer.
- **State Attestation Protocol.** A planned open standard for signed, read-only partner state is
  designed but not implemented.
- **Untested paths.** The release workflow and a live OCI deploy have not run yet. They are
  written, and Terraform validates.

## Documentation

| Topic                                                                                       | Link                                                                         |
| ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Integrate your app: verify deliveries (Node, Python, Go), checkpoints, remediation endpoint | [docs/integration-guide.md](docs/integration-guide.md)                       |
| Write flows: sources, probes, assertions, timing                                            | [docs/flows.md](docs/flows.md)                                               |
| Architecture and design decisions                                                           | [docs/architecture.md](docs/architecture.md) · [ADRs](docs/adr)              |
| Run it: config, upgrades, backups, key rotation, scaling                                    | [docs/operations.md](docs/operations.md) · [runbooks](docs/runbooks.md)      |
| Deploy on Oracle Cloud                                                                      | [docs/deploy-oci.md](docs/deploy-oci.md)                                     |
| Security model and threat analysis                                                          | [docs/security.md](docs/security.md) · [report a vulnerability](SECURITY.md) |
| Performance                                                                                 | [docs/benchmarks.md](docs/benchmarks.md)                                     |
| Contribute                                                                                  | [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)            |

## License

[Apache-2.0](LICENSE)
