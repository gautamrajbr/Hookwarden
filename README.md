# Hookwarden

**Production invariants as code.**

Unit tests check your code before deploy. Hookwarden checks reality after deploy.

You declare the business rules your systems must always satisfy, for example _"every paid order has
a supplier order within 15 minutes, and the money matches"_. Hookwarden checks them continuously
across your database, your payment provider and your partners' APIs:

- Grace windows, so normal async lag is not an alarm.
- An evidence timeline behind every verdict.
- Fixes only through human-approved, signed requests to your app.

To make sure it never judges on incomplete data, it also includes a **reliable webhook inbox that
notices when webhooks are missing** and recovers them from the provider's API.

TypeScript · Node.js 24 · PostgreSQL only (no Redis, no Kafka) · Apache-2.0

## The failures it catches

| Failure in production                                                   | What Hookwarden does                                                                                                                                                             |
| ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Your app is down when webhooks arrive                                   | Stores every webhook **before** acknowledging, then delivers with retries, backoff, circuit breaking and a DLQ with replay.                                                      |
| The provider **silently disables** your webhook after repeated failures | The gap detector compares the provider's API with what arrived, alerts "webhooks look disabled", and re-injects the missing events.                                              |
| Handler crashes after the payment but before the supplier call          | The `supplier_order_placed` step violates after its grace window. An operator proposes the fix the flow declares, another admin approves, and your app performs it idempotently. |
| Supplier answers `200 OK`, then loses the order                         | Partner API probe: exactly those orders violate `supplier_confirmed`.                                                                                                            |
| A refund made in the provider dashboard (nobody told the shop)          | A watched money-parity step breaks _after_ it had passed, and is reported as such.                                                                                               |
| Shipping takes 40 h against a 48 h promise                              | Nothing. That is lag, not a failure.                                                                                                                                             |

## See it in a minute

```sh
git clone <this repo> && cd hookwarden
npm install
npm run demo
```

The demo runs the whole world on your machine (embedded Postgres, no Docker): Hookwarden, a mock
payment provider, a mock shop and a flaky mock fulfilment partner. It uses a simulated clock, so
grace windows of minutes pass instantly. This is real output:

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

Afterwards the UI stays up (URL and admin token are printed), so you can browse evidence timelines,
violations, gaps and alerts. `npm run sandbox` runs the same world in real time with live traffic
and prints commands to break things. To add Prometheus, Grafana and Jaeger, use
`docker compose -f docker-compose.sandbox.yml up`.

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
Reference: [docs/flows.md](docs/flows.md).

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
([integration guide](docs/integration-guide.md)).

## Quick start

| Goal                               | Command                                                                |
| ---------------------------------- | ---------------------------------------------------------------------- |
| Guided demo                        | `npm run demo`                                                         |
| Everything live, break it yourself | `npm run sandbox`                                                      |
| Production on one host             | `cp .env.example .env` (set keys), then `docker compose up -d --build` |
| Oracle Cloud                       | [docs/deploy-oci.md](docs/deploy-oci.md) (Terraform)                   |
| Development                        | `npm run db:dev` (embedded Postgres), `npm run migrate`, `npm run dev` |

Then, with the CLI:

```sh
hookwarden token create --name me --role admin
hookwarden endpoint create --slug razorpay-live --provider razorpay --secret-env RZP_WEBHOOK_SECRET
hookwarden destination add --endpoint razorpay-live --url https://app.example.com/webhooks
hookwarden flow upload examples/flows/order_fulfillment.yaml --activate
```

## Compared with

| Tool                                           | Great at                                  | What Hookwarden adds                                                                |
| ---------------------------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------- |
| Webhook gateways (Svix, Hookdeck, Convoy)      | Reliable delivery of webhooks that arrive | Noticing webhooks that **never arrived**, and checking what happened after delivery |
| Durable execution / outbox (Temporal, Inngest) | Making your own code run to completion    | Checking state your code doesn't control: provider, partners, manual edits          |
| Observability (Prometheus, Datadog, Sentry)    | Metrics, logs, errors                     | Business rules across systems, with grace windows and per-entity evidence           |
| Finance reconciliation tools                   | Settlement and books at period close      | Operational checks within minutes, per order                                        |

Hookwarden is not a ledger, not a workflow engine and not a hosted service. It doesn't fix things
on its own, and it is not built for millions of events per second
([ADR 0001](docs/adr/0001-postgres-only.md)). On a laptop, one process measured about 700–860
durable ingests/s and about 1,100 deliveries/s ([benchmarks](docs/benchmarks.md)).

## Status

Pre-1.0. Built milestone by milestone with tests at each step; see
[implementation_plan.md](implementation_plan.md).

Not built yet:

- **Payment providers.** Inbound signature checks support Razorpay, Stripe, GitHub, Standard
  Webhooks and generic HMAC. Gap detection and payment probes support **Razorpay only**, so far
  tested against a Razorpay-compatible mock rather than the live API.
- **Email alerts.** There is no email channel yet. Use Slack, or a signed webhook into your mailer.
- **State Attestation Protocol.** A planned open standard for signed, read-only partner state is
  designed but not implemented.
- **Untested paths.** The Docker image build, the release workflow and a live OCI deploy have not
  run yet. They are written, and Terraform validates.

## Documentation

- [Integration guide](docs/integration-guide.md): verify deliveries (Node, Python, Go), checkpoints,
  remediation endpoint
- [Flows](docs/flows.md): sources, probes, assertions, timing
- [Architecture](docs/architecture.md) and [ADRs](docs/adr)
- [Operations](docs/operations.md): config, upgrades, backups, key rotation, scaling ·
  [Runbooks](docs/runbooks.md)
- [Security model](docs/security.md) · [Reporting vulnerabilities](SECURITY.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

Apache-2.0
