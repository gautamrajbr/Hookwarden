# Flows: production invariants as code

A flow says: **for every _anchor_ (e.g. an order), these _steps_ must become true, each within its
_grace window_.** Hookwarden finds anchors, probes each step read-only, keeps an evidence timeline
and opens a violation when a step is late or wrong. It closes the violation by itself when the step
catches up.

A full example is [examples/flows/order_fulfillment.yaml](../examples/flows/order_fulfillment.yaml).

```sh
hookwarden flow validate flows/order_fulfillment.yaml        # schema + semantic checks + dry run
hookwarden flow upload   flows/order_fulfillment.yaml --activate
```

Uploading creates a new immutable version, identified by the hash of its canonical form. Running
instances keep the version they started with. A new version never duplicates instances for anchors
that are already tracked.

## Structure

```yaml
name: order_fulfillment # lowercase, unique
description: …
sources: { <name>: <source>, … } # where probes read from
anchor: { source, query, … } # what to track
steps: [<step>, …] # what must become true
remediationTarget: { url, secretEnv } # optional, where approved fixes are sent
```

## Sources

Everything is read-only. Credentials never appear in the file: they come from environment variables
or are encrypted in Hookwarden's database.

| type                | Fields                                                                                                   | Probe reads                                                                               |
| ------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `postgres`          | `dsnEnv` (env var with a connection string; use a SELECT-only user), `statementTimeoutMs` (default 3000) | Runs in a `READ ONLY` transaction with a statement timeout.                               |
| `razorpay`          | `connection` (name from `hookwarden psp add`)                                                            | GET-only Razorpay API, shared rate budget with the gap detector.                          |
| `http`              | `baseUrl`, `headers` (values may be `env:NAME`), `rateBudgetPerMin` (60), `timeoutMs` (5000)             | GET only, SSRF-protected (pinned DNS, private IPs blocked unless `ALLOW_PRIVATE_PROBES`). |
| `hookwarden_events` | `endpoint` (inbound endpoint slug)                                                                       | Webhooks Hookwarden itself received.                                                      |
| `checkpoints`       | —                                                                                                        | Progress your app reported (`POST /api/v1/checkpoints`).                                  |

## Anchor

```yaml
anchor:
  source: store # must be a postgres source
  query: | # $1, $2 = discovery window [from, to)
    select id::text as key, razorpay_order_id, net_paid_paise, created_at as started_at
    from orders where created_at >= $1 and created_at < $2 and status <> 'cancelled'
  discoverEvery: 1m # default 1m
  closeAfter: 7d # stop tracking (default 7d); open violations close as instance_closed
  backfill: 1h # first run looks back this far (default 1h)
  overlap: 5m # re-scan overlap between runs (default 5m)
```

The query must return `key` and `started_at`. Every other column becomes `{{anchor.<column>}}`.

## Steps

```yaml
- key: supplier_order_placed
  description: …
  after: [payment_captured] # prerequisites (a DAG; cycles and unknown keys are rejected)
  graceWindow: 15m # 30s, 2m, 48h, 7d …
  severity: critical # info | warning (default) | critical
  watch: false # true: keep re-checking after it passed (see below)
  probe:
    {
      source: store,
      query: 'select supplier_order_id from orders where id = $1',
      params: ['{{anchor.key}}'],
    }
  assert: { not_null: supplier_order_id }
  blindSpot: { checkpoint: { source: reports }, onStartedWithoutResult: manual_check }
  remediations:
    - action: retry_supplier_order
      description: Ask the shop to re-submit the supplier order (idempotent by order id)
```

### Timing

- A step with no prerequisites becomes eligible at the anchor's `started_at`. Otherwise it becomes
  eligible when Hookwarden **saw** its last prerequisite resolved. Its deadline is
  `eligible + graceWindow`.
- Before the deadline, a failing probe is just lag (`in_flight`). After it, the step is `violated`.
  If the probe passes later, the violation closes as `auto_resolved`.
- A probe **error** (source down, timeout, 429) is not a failure. The step stays unknown, the
  evidence records the error, and no violation is raised from errors alone.
- Checks run just after the nearest deadline. Otherwise the interval grows with the instance's age
  (30 s while young, 2 min, 10 min, then 30 min after a day), with jitter.

### Step states

`waiting` → `in_flight` → `ok` · `violated` → `auto_resolved` · `manual_check` · `acknowledged`

- `acknowledged`: an operator accepted the violation, for example because it was fixed out of band.
  Dependent steps then continue.
- `watch: true`: the step keeps being checked after it passed, until the instance closes. If it
  breaks later (an out-of-band refund breaks money parity), it is a violation:
  "held before; broke after it was satisfied".
- `blindSpot`: if the grace window passes while the app's latest checkpoint for this step is
  `started` with no result, the step becomes `manual_check` instead of `violated`. The app may have
  crashed after calling the partner, so blindly retrying could do it twice.

## Probes

| Source            | Probe fields                                                                                       | Observed value                                                        |
| ----------------- | -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| postgres          | `query` (no templates in SQL), `params: [...]` (templates allowed), `many`                         | First row, `null` if none. All rows with `many: true`.                |
| razorpay          | `op: order_payments \| payment \| refunds_for_payment`, `params: { orderId \| paymentId }`         | API JSON; `null` on 404.                                              |
| http              | `request: { path, query }` (templates allowed)                                                     | Response JSON; `null` on 404; other non-2xx are errors.               |
| hookwarden_events | `dedupeKeyPrefix`, `eventType`, `match: { path, equals }`, `within` (default 1d before the anchor) | `{ count, latest: { id, eventType, source, receivedAt } }` or `null`. |
| checkpoints       | `step` (default: this step)                                                                        | `{ status, externalRef, details, reportedAt }` or `null`.             |

**Templates:** `{{anchor.<column>}}` and `{{steps.<key>.observed.<path>}}` (the value a
prerequisite observed when it passed). A string that is only a template keeps the value's type, so
`"{{anchor.amount}}"` becomes `54900`, not `"54900"`. Step references are checked at upload: referring to a step that is not a prerequisite
(directly or indirectly) is rejected.

## Assertions

All listed assertions must pass. `path` is relative to the observed value (`status`,
`$.items[0].id`).

| Assertion                                | Passes when                                                                                                        |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `exists: true \| false`                  | Observed is present (non-null, non-empty array), or absent.                                                        |
| `not_null: <path>`                       | The value at path is not null, undefined or `""`.                                                                  |
| `equals` / `not_equals: { path, value }` | Value at path equals / differs.                                                                                    |
| `in: { path, values: [...] }`            | Value at path is one of `values`.                                                                                  |
| `gte` / `lte: { path, value }`           | Numeric comparison.                                                                                                |
| `count_gte: { path, value }`             | Array length at path ≥ value.                                                                                      |
| `money_parity: { expected, tolerance }`  | Sum of captured minus refunded over the observed payments (array or `.items`) is within `tolerance` of `expected`. |

## Remediations

Steps may declare actions. Operators can propose only declared actions, and an admin other than the
proposer approves (two-person rule, on by default). The request goes to `remediationTarget.url`,
signed with the secret in env var `secretEnv`. See
[integration-guide.md](integration-guide.md#4-take-remediation-requests). Hookwarden itself never
writes to your systems.

## Safety rules enforced at upload

- SQL text cannot contain templates. Values go through bind parameters only.
- Postgres probes run read-only with a timeout. HTTP probes are GET only and SSRF-checked.
- Secrets come from env (`dsnEnv`, `env:NAME`, `secretEnv`) or from encrypted PSP connections.
- Size limits: 256 KiB per file, 50 steps, aliases capped, no custom YAML tags. Evidence rows are
  capped at 8 KiB and redacted (`REDACT_KEYS`).
