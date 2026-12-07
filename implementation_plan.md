# Hookwarden — Implementation Plan

> **Production invariants as code.**
> Declare the business rules your systems must always satisfy ("every paid order has a supplier order within 15 min, and the money matches"). Hookwarden checks them continuously across your database, payment provider and partner APIs, with grace windows, evidence timelines and safe, human-approved fixes.
> Ships with a built-in reliable webhook inbox that **knows when webhooks are missing** and recovers them, plus the reference implementation of an open **State Attestation Protocol** so companies can prove they agree on shared state.
> TypeScript · Node.js 24 · PostgreSQL only (no Redis, no Kafka).

Unit tests check code before deploy. Hookwarden checks reality after deploy.

Status: **DRAFT for review** · Target folder: `C:\Users\Zhyrex\Documents\hookwarden`

---

## 0. How to use this document

- Sections 1–3: what we are building and why it is different.
- Sections 4–12: the technical design (architecture, schema, algorithms, APIs, security).
- Section 13: testing + fault-injection sandbox.
- Section 14: deployment (Docker, CI/CD, OCI Terraform).
- **Section 15: milestones M0–M10 with checklists.** Tick boxes as we go. Each milestone ends green (typecheck, lint, tests) and is committed.
- Section 16: production-ready definition of done.
- Section 17: honest claims for README / resume.
- Section 18: risks and open decisions.
- Section 20: State Attestation Protocol (vision, spec outline, milestone M11).

---

## 1. Problem

Real failures seen in production commerce stacks (payment → app DB → supplier → shipping):

| # | Failure | Why existing tools miss it |
|---|---------|----------------------------|
| P1 | App is down / slow when webhook arrives → provider retries, then gives up | Provider retry windows are finite. |
| P2 | **Provider disables the webhook** after repeated failures (Razorpay disables after ~24h of failures) → events silently stop | Webhook gateways only see what arrives. Nothing arrives, nothing alerts. |
| P3 | Handler crashes between DB write and supplier call (dual-write) → payment captured, no supplier order | Queues/outbox prevent this *inside* your code only if used everywhere; they can't detect it after the fact. |
| P4 | Supplier returns `200 OK` but later drops/cancels the order | Supplier state lives outside your system. |
| P5 | Out-of-band refund / manual DB edit → money no longer matches order | No webhook or a missed one; nobody compares totals. |
| P6 | Shipment never happens within SLA | Long-running (24–48h) steps; alerting must tolerate normal lag. |
| P7 | Hard to debug: "did the webhook come? what did we answer? can I replay it to localhost?" | Provider dashboards are limited and per-provider. |

## 2. Solution in one paragraph

**Headline: production invariants as code.** The core of Hookwarden is the invariant engine (§9): versioned YAML rules over real production systems, evaluated continuously, with grace windows for eventual consistency and an evidence trail for every verdict. The webhook inbox (§6–7) and gap detector (§8) exist so the engine always has complete, trustworthy event data; the State Attestation Protocol (§20) extends the same checks across company boundaries.

Hookwarden sits in front of your app. It **verifies and durably stores every inbound webhook before acknowledging**, delivers it to your app with retries, leases, circuit breaking and a DLQ (P1, P7). A **gap detector** independently polls the payment provider's read APIs in time windows and compares against what was received; missing events are flagged and optionally **re-injected as recovered events** through the same delivery pipeline (P2). A **workflow reconciler** runs declarative flow definitions (YAML) that describe each step of a business workflow, its data source (read-only SQL, PSP API, HTTP API, Hookwarden's own inbox, host-reported checkpoints), an assertion, and a **grace window**; it records an evidence timeline and opens violations when a step is late or wrong, auto-resolving when it catches up (P3–P6). Fixes are never executed by Hookwarden directly: an operator approves a **signed, idempotent remediation webhook** sent to the host app.

## 3. Positioning (honest)

Prior art exists for each part. What's new is the combination.

- Webhook gateways/inboxes: Svix, Hookdeck, Convoy (OSS, Go, Postgres+Redis), Hook0. → Strong delivery, **no detection of webhooks that never arrived**, no workflow verification.
- Reconciliation: hookrecon / stripe sync-engine (single-hop Stripe→Postgres), formance/Blnk (ledgers), Cointab/Modern Treasury (finance close, T+2). → Not real-time operational workflow checks.
- Durable execution: Temporal, Inngest, outbox pattern. → Prevent bugs in your code; can't see disabled webhooks, external drift, manual edits.

- Observability (Datadog, Grafana, Sentry): watch metrics, logs and errors — not cross-system business rules with grace windows.
- Policy as code (OPA, AWS Config): checks infrastructure config, not business state across systems.
- Cross-company state: EDI (heavy, legacy), blockchain/DLT (overkill). → No lightweight open HTTP standard for "prove we agree on entity X".

**Hookwarden's claim:** one lightweight, self-hosted TS + Postgres service that (a) evaluates production invariants as code across systems, (b) is a reliable webhook inbox, (c) detects and fills webhook gaps from provider APIs, (d) stays read-only toward your systems, (e) is the reference implementation of an open State Attestation Protocol.

Non-goals: ledger/double-entry accounting, settlement/T+2 finance reconciliation, payload transformation with AI, executing fixes directly, multi-tenant SaaS.

---

## 4. Architecture

```
                 Provider (Razorpay / Stripe / GitHub / generic)
                         │  POST signed webhook
                         ▼
┌──────────────────────────────── Hookwarden ────────────────────────────────┐
│  [api]  Ingest  ── verify HMAC on raw bytes ── TX{event + jobs} ── 202     │
│         Operator API + UI + /metrics + /healthz /readyz                    │
│                                                                             │
│  [worker] Delivery engine: claim (SKIP LOCKED + lease) → SSRF-safe POST    │
│           → attempt log → success | retry(backoff+jitter) | DLQ            │
│           circuit breaker per destination                                   │
│                                                                             │
│  [scheduler] task runner (SKIP LOCKED):                                     │
│     • gap detector   (PSP read APIs, windowed, rate-budgeted)               │
│     • reconciler     (flow instances, probes, grace windows, evidence)      │
│     • retention      (batched purge)                                        │
│     • alerting       (violations/gaps → Slack/webhook/email via delivery)   │
└──────────────┬──────────────────────────────────────────────────────────────┘
               │ PostgreSQL (single source of truth, LISTEN/NOTIFY for wakeups)
               ▼
   Your app  ◀── signed delivery (Standard Webhooks headers)
   Your app  ◀── signed remediation requests (operator-approved)
   Your DB   ──▶ read-only SQL probes (READ ONLY role)
   PSP / 3PL ──▶ read-only GET probes
```

One codebase, one Docker image. Process role chosen by `HOOKWARDEN_ROLE=api|worker|scheduler|all` (`all` for small installs / dev).

Scaling model:
- `api`: stateless, scale horizontally behind a load balancer.
- `worker`: N replicas; correctness from `FOR UPDATE SKIP LOCKED` + lease + fencing token.
- `scheduler`: N replicas safe; every periodic task is a row claimed with SKIP LOCKED, so only one runs at a time.

### 4.1 Tech stack

| Concern | Choice | Why |
|---|---|---|
| Runtime | Node.js 24, TypeScript strict, ESM | Requested; modern. |
| HTTP | Fastify 5 | Raw-body control via content-type parser, fast, schema validation, OpenAPI plugin. |
| DB driver | `pg` (node-postgres) + hand-written SQL | Explicit locking SQL; no ORM magic around SKIP LOCKED. |
| Migrations | Own SQL-file runner (`migrations/NNNN_name.sql`, checksum table, advisory lock) | Small, transparent. |
| Outbound HTTP | `undici` with custom `connect.lookup` | DNS pinning for SSRF safety. |
| IP checks | `ipaddr.js` | CIDR range classification (v4 + v6, mapped addrs). |
| Validation | `zod` | Config, API bodies, flow YAML. |
| Flow files | `yaml` | Declarative flows. |
| Logs | `pino` with redaction | JSON logs. |
| Metrics | `prom-client` | `/metrics`. |
| Tracing | `@opentelemetry/sdk-node` + OTLP exporter | Ingest → persist → deliver spans; `traceparent` propagated. |
| CLI | `commander` | `hookwarden migrate|token|replay|dlq|flow`. |
| UI | Server-rendered HTML (TS template functions) + small vanilla JS, no build step | Zero frontend toolchain; ships in same image. |
| Tests | `vitest`, real Postgres (embedded-postgres locally, Postgres service in CI) | SKIP LOCKED can't be faked. |
| Lint/format | ESLint (typescript-eslint, strict) + Prettier | |
| Load test | `autocannon` script | Published benchmarks. |

### 4.2 Repository layout

```
hookwarden/
├─ src/
│  ├─ main.ts                    # role dispatch
│  ├─ config/                    # zod env schema, defaults
│  ├─ db/                        # pool, tx helper, migrate runner, notify
│  ├─ crypto/                    # hmac verify, AES-GCM secret box, tokens, uuidv7
│  ├─ ingest/                    # route, raw body parser, providers/*, dedupe
│  ├─ delivery/                  # claimer, sender, backoff, circuit, ssrf, worker loop
│  ├─ gaps/                      # psp clients (razorpay), sweeper, synthesizer
│  ├─ reconcile/                 # flow schema, loader, probes/*, assertions, engine
│  ├─ remediation/               # proposals, approvals, outbound
│  ├─ alerts/                    # channels (slack, webhook, email), dedupe
│  ├─ scheduler/                 # task table runner
│  ├─ api/                       # operator REST routes, auth, rbac, audit, openapi
│  ├─ ui/                        # server-rendered pages + static js/css
│  ├─ observability/             # logger, metrics, tracing
│  └─ cli/                       # commander entry
├─ migrations/                   # 0001_init.sql ...
├─ flows/examples/               # order_fulfillment.yaml
├─ sandbox/
│  ├─ mock-psp/                  # Razorpay-compatible subset + webhook sender + chaos knobs
│  ├─ mock-store/                # host app with orders DB, dual-write crash knob
│  ├─ flaky-3pl/                 # drops 10% after 200, delays, 429s
│  └─ scenarios/                 # scripted chaos scenarios + assertions
├─ test/
│  ├─ unit/  integration/  e2e/
│  └─ helpers/                   # pg harness, fake clock, mock target
├─ deploy/
│  ├─ docker/ (Dockerfile)  docker-compose.yml  docker-compose.sandbox.yml
│  ├─ grafana/ (dashboard.json, alerts.yml)  prometheus/
│  └─ terraform/oci/
├─ docs/ (architecture.md, adr/, integration-guide.md, operations.md, security.md, flows.md)
├─ .github/workflows/ (ci.yml, release.yml, codeql.yml)
├─ README.md  LICENSE (Apache-2.0)  SECURITY.md  CONTRIBUTING.md  CHANGELOG.md
```

---

## 5. Data model (PostgreSQL 16+)

All IDs are UUIDv7 generated in the app (time-ordered, PG16-compatible). All timestamps `timestamptz`. Secrets stored encrypted (see §10.3).

### 5.1 Gateway tables

```sql
create table endpoints (
  id               uuid primary key,
  slug             text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{2,63}$'),
  name             text not null,
  provider         text not null check (provider in
                     ('razorpay','stripe','github','standard_webhooks','generic_hmac','none')),
  signature_config jsonb not null default '{}',     -- header name, encoding, tolerance...
  secrets_enc      bytea[] not null default '{}',   -- max 2 (rotation), AES-GCM sealed
  dedupe_strategy  text not null default 'provider'
                     check (dedupe_strategy in ('provider','natural_key','payload_hash')),
  max_body_bytes   integer not null default 1048576 check (max_body_bytes between 1024 and 10485760),
  status           text not null default 'active' check (status in ('active','paused','disabled')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

create table destinations (
  id                    uuid primary key,
  endpoint_id           uuid not null references endpoints(id) on delete cascade,
  name                  text not null,
  url                   text not null,
  outbound_secret_enc   bytea not null,             -- signs deliveries (Standard Webhooks)
  forward_headers       text[] not null default '{}', -- e.g. {'x-razorpay-signature'}
  timeout_ms            integer not null default 10000 check (timeout_ms between 1000 and 60000),
  max_attempts          integer not null default 12,
  backoff_base_ms       integer not null default 5000,
  backoff_cap_ms        integer not null default 3600000,
  retry_on_4xx          boolean not null default false,
  allow_private_network boolean not null default false,
  max_in_flight         integer not null default 8,
  circuit_state         text not null default 'closed' check (circuit_state in ('closed','open','half_open')),
  circuit_opened_at     timestamptz,
  consecutive_failures  integer not null default 0,
  enabled               boolean not null default true,
  created_at            timestamptz not null default now(),
  updated_at            timestamptz not null default now(),
  unique (endpoint_id, name)
);

create table events (
  id                 uuid primary key,
  endpoint_id        uuid not null references endpoints(id),
  dedupe_key         text not null,
  provider_event_id  text,
  event_type         text,
  source             text not null check (source in ('webhook','recovered','internal')),
  received_at        timestamptz not null default now(),
  headers            jsonb not null,                 -- lower-cased, hop-by-hop removed
  body               bytea not null,                 -- exact raw bytes
  body_sha256        bytea not null,
  content_type       text,
  remote_ip          inet,
  duplicate_count    integer not null default 0,
  last_duplicate_at  timestamptz,
  unique (endpoint_id, dedupe_key)
);
create index events_endpoint_received on events (endpoint_id, received_at desc);
create index events_type on events (endpoint_id, event_type, received_at desc);

create table delivery_jobs (
  id               uuid primary key,
  event_id         uuid not null references events(id) on delete cascade,
  destination_id   uuid references destinations(id),
  kind             text not null check (kind in ('event','replay','remediation','alert')),
  target_url       text,                            -- set for replay-to-URL / alert / remediation
  state            text not null check (state in
                     ('pending','in_progress','retrying','succeeded','dead','cancelled')),
  attempt_count    integer not null default 0,
  max_attempts     integer not null,
  next_attempt_at  timestamptz not null default now(),
  lease_id         uuid,                             -- fencing token
  locked_by        text,
  locked_until     timestamptz,
  last_error       text,
  created_by       text,                             -- 'system' or operator token name
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  completed_at     timestamptz
);
create unique index delivery_jobs_one_per_dest on delivery_jobs (event_id, destination_id) where kind = 'event';
create index delivery_jobs_due   on delivery_jobs (next_attempt_at) where state in ('pending','retrying');
create index delivery_jobs_lease on delivery_jobs (locked_until)    where state = 'in_progress';
create index delivery_jobs_dead  on delivery_jobs (updated_at desc) where state = 'dead';

create table delivery_attempts (
  id                uuid primary key,
  job_id            uuid not null references delivery_jobs(id) on delete cascade,
  attempt_no        integer not null,
  worker_id         text not null,
  target_url        text not null,
  resolved_ip       inet,
  started_at        timestamptz not null,
  duration_ms       integer,
  outcome           text not null check (outcome in
                      ('success','http_error','timeout','network_error','ssrf_blocked',
                       'circuit_open','lease_lost')),
  status_code       integer,
  response_headers  jsonb,
  response_snippet  text,                            -- first 4 KiB, UTF-8 safe
  error             text,
  unique (job_id, attempt_no)
);

create table rejected_requests (                    -- debugging bad signatures; 7d retention
  id          uuid primary key,
  endpoint_id uuid references endpoints(id) on delete cascade,
  at          timestamptz not null default now(),
  reason      text not null,                         -- bad_signature | too_large | paused | stale_timestamp
  remote_ip   inet,
  headers     jsonb,
  body_prefix bytea                                  -- first 2 KiB only
);
```

DLQ = `delivery_jobs where state='dead'` (no copy table; one source of truth).

### 5.2 Gap detection tables

```sql
create table psp_connections (
  id                  uuid primary key,
  provider            text not null check (provider in ('razorpay')),   -- stripe later
  name                text not null unique,
  credentials_enc     bytea not null,
  api_base_url        text not null default 'https://api.razorpay.com',
  inject_endpoint_id  uuid references endpoints(id),  -- where recovered events go
  event_types         text[] not null,                -- e.g. {payment.captured,payment.failed,refund.processed}
  auto_recover        boolean not null default false, -- false = flag only, operator recovers
  lookback            interval not null default '6 hours',
  settle_delay        interval not null default '10 minutes', -- don't flag events younger than this
  window_size         interval not null default '15 minutes',
  rate_budget_per_min integer not null default 30,    -- protect live checkout quota
  enabled             boolean not null default true
);

create table psp_sweep_state (
  connection_id     uuid primary key references psp_connections(id) on delete cascade,
  swept_until       timestamptz not null,              -- high-water mark
  last_run_at       timestamptz,
  last_status       text,
  throttle_factor   real not null default 1.0          -- adaptive 429 backoff
);

create table gap_findings (
  id                  uuid primary key,
  connection_id       uuid not null references psp_connections(id),
  natural_key         text not null,                   -- e.g. payment.captured:pay_ABC
  entity_type         text not null,
  entity_id           text not null,
  expected_event_type text not null,
  entity_snapshot     jsonb not null,
  detected_at         timestamptz not null default now(),
  status              text not null default 'open' check (status in
                        ('open','recovered','late_webhook_arrived','ignored')),
  recovered_event_id  uuid references events(id),
  resolved_at         timestamptz,
  resolved_by         text,
  unique (connection_id, natural_key)
);
```

### 5.3 Reconciler tables

```sql
create table flows (
  id              uuid primary key,
  name            text not null,
  version         integer not null,
  definition      jsonb not null,                    -- validated, normalized YAML
  definition_sha  bytea not null,
  active          boolean not null default false,
  created_by      text not null,
  created_at      timestamptz not null default now(),
  unique (name, version)
);
create unique index flows_one_active on flows (name) where active;

create table flow_instances (
  id             uuid primary key,
  flow_id        uuid not null references flows(id),
  anchor_key     text not null,                      -- e.g. order id
  anchor_data    jsonb not null,
  state          text not null check (state in ('active','completed','closed')),
  has_violation  boolean not null default false,
  started_at     timestamptz not null,               -- anchor timestamp
  next_check_at  timestamptz not null,
  lease_id       uuid,
  locked_until   timestamptz,
  closes_at      timestamptz not null,               -- stop checking after closeAfter
  completed_at   timestamptz,
  unique (flow_id, anchor_key)
);
create index flow_instances_due on flow_instances (next_check_at) where state = 'active';

create table step_states (
  instance_id        uuid not null references flow_instances(id) on delete cascade,
  step_key           text not null,
  status             text not null check (status in
                       ('waiting','in_flight','ok','violated','auto_resolved','manual_check','acknowledged')),
  became_eligible_at timestamptz,                    -- when prerequisites completed
  deadline_at        timestamptz,                    -- eligible + graceWindow
  observed           jsonb,                          -- last probe output (used by later steps)
  last_checked_at    timestamptz,
  resolved_at        timestamptz,
  primary key (instance_id, step_key)
);

create table evidence (
  id          bigint generated always as identity primary key,
  instance_id uuid not null references flow_instances(id) on delete cascade,
  step_key    text not null,
  at          timestamptz not null default now(),
  probe       text not null,                         -- 'sql:store', 'razorpay:order_payments', ...
  outcome     text not null check (outcome in ('pass','fail','error','unknown')),
  observed    jsonb,                                 -- redacted, size-capped
  note        text
);
create index evidence_instance on evidence (instance_id, at);

create table violations (
  id            uuid primary key,
  instance_id   uuid not null references flow_instances(id) on delete cascade,
  step_key      text not null,
  severity      text not null check (severity in ('info','warning','critical')),
  opened_at     timestamptz not null default now(),
  closed_at     timestamptz,
  close_reason  text check (close_reason in ('auto_resolved','acknowledged','remediated','instance_closed')),
  closed_by     text,
  alerted_at    timestamptz
);
create unique index violations_one_open on violations (instance_id, step_key) where closed_at is null;

create table checkpoints (                           -- optional, pushed by host app
  id           uuid primary key,
  flow_name    text not null,
  anchor_key   text not null,
  step_key     text not null,
  status       text not null check (status in ('started','succeeded','failed')),
  external_ref text,
  details      jsonb,
  reported_at  timestamptz not null default now()
);
create index checkpoints_lookup on checkpoints (flow_name, anchor_key, step_key, reported_at desc);

create table remediations (
  id               uuid primary key,
  violation_id     uuid not null references violations(id),
  action           text not null,
  payload          jsonb not null,
  state            text not null check (state in
                     ('proposed','approved','sent','delivered','failed','rejected')),
  idempotency_key  text not null unique,
  proposed_by      text not null,
  approved_by      text,
  approved_at      timestamptz,
  job_id           uuid references delivery_jobs(id),
  created_at       timestamptz not null default now()
);
```

### 5.4 Platform tables

```sql
create table api_tokens (
  id           uuid primary key,
  name         text not null unique,
  token_hash   bytea not null unique,                 -- sha256 of 256-bit random token
  role         text not null check (role in ('viewer','operator','admin','reporter')),
  created_by   text not null,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz,
  last_used_at timestamptz,
  revoked_at   timestamptz
);

create table audit_log (
  id          bigint generated always as identity primary key,
  at          timestamptz not null default now(),
  actor       text not null,
  action      text not null,                         -- replay, retry, ack, approve, config.update ...
  target_type text not null,
  target_id   text,
  details     jsonb not null default '{}',
  ip          inet
);

create table scheduled_tasks (
  name          text primary key,                    -- gap_sweep:<conn>, flow_discover:<flow>, retention, alerts
  interval_ms   integer not null,
  next_run_at   timestamptz not null default now(),
  locked_until  timestamptz,
  lease_id      uuid,
  last_status   text,
  last_error    text,
  last_run_at   timestamptz
);

create table schema_migrations (
  version     integer primary key,
  name        text not null,
  checksum    bytea not null,
  applied_at  timestamptz not null default now()
);
```

DB roles created by migration docs (not app): `hookwarden_owner` (migrations), `hookwarden_app` (DML only, no DDL).

---

## 6. Ingest (inbound path)

Route: `POST /in/:slug`

1. Look up endpoint by slug (cached 5 s, invalidated via `NOTIFY endpoint_changed`). Unknown → **404**. `paused` → **503** + `Retry-After: 60` (provider retries later). `disabled` → **410**.
2. Raw body: Fastify content-type parser for `*` with `parseAs: 'buffer'` and `bodyLimit = endpoint.max_body_bytes` (global hard cap 10 MiB). Over limit → **413** (+ `rejected_requests`).
3. Signature verification on **raw bytes** (§6.1). Fail → **401** (+ `rejected_requests`, rate-limited insert).
4. Compute `dedupe_key` (§6.2), `event_type`, `provider_event_id`.
5. Single transaction:
   ```sql
   insert into events (...) values (...)
   on conflict (endpoint_id, dedupe_key) do update
     set duplicate_count = events.duplicate_count + 1, last_duplicate_at = now()
   returning id, (xmax = 0) as inserted;
   -- if inserted: one delivery_job per enabled destination (kind='event')
   insert into delivery_jobs (...) select ... from destinations where endpoint_id = $1 and enabled;
   -- then: notify delivery_wakeup;
   ```
6. **Only after COMMIT**: new → **202** `{ "id": "...", "status": "accepted" }`; duplicate → **200** `{ "id": "...", "status": "duplicate" }`.
7. Any DB error / pool timeout (default 2 s acquire timeout) → **503**. Provider retries. Never 2xx without commit.

Headers stored: lower-cased; hop-by-hop (`connection`, `keep-alive`, `transfer-encoding`, `te`, `upgrade`, `proxy-*`) and `authorization`/`cookie` dropped.

Rate limiting: per-IP token bucket (in-memory per api instance, `@fastify/rate-limit`), default 50 rps burst 200 per IP; documented that a proxy/WAF should do global limits.

### 6.1 Signature providers

All comparisons via `crypto.timingSafeEqual` on equal-length buffers (length mismatch → fail without throwing). Up to 2 secrets tried (rotation).

| Provider | Header | Algorithm |
|---|---|---|
| `razorpay` | `x-razorpay-signature` | hex(HMAC-SHA256(secret, rawBody)) |
| `github` | `x-hub-signature-256` | `sha256=` + hex(HMAC-SHA256(secret, rawBody)) |
| `stripe` | `stripe-signature` (`t=..,v1=..`) | hex(HMAC-SHA256(secret, `${t}.${rawBody}`)), tolerance 300 s, any v1 match |
| `standard_webhooks` | `webhook-id`, `webhook-timestamp`, `webhook-signature` | base64(HMAC-SHA256(base64decode(whsec_…), `${id}.${ts}.${body}`)), tolerance 300 s, space-separated `v1,` list |
| `generic_hmac` | configurable header | HMAC sha256/sha512, hex/base64, optional prefix, optional timestamp header + tolerance |
| `none` | — | Only allowed when `ALLOW_UNSIGNED_ENDPOINTS=true` (dev). |

### 6.2 Dedupe keys

| Strategy | Key |
|---|---|
| `provider` | provider event id (`x-razorpay-event-id`, Stripe `id`, GitHub `x-github-delivery`, `webhook-id`) — fallback to payload hash if absent |
| `natural_key` | `${event_type}:${primary_entity_id}` (Razorpay default, e.g. `payment.captured:pay_123`). **Same key computed by gap detector → webhook and recovered event dedupe each other.** |
| `payload_hash` | `sha256:` + hex(sha256(rawBody)) |

Razorpay endpoints default to `natural_key`; `x-razorpay-event-id` still stored in `provider_event_id`.

---

## 7. Delivery engine

### 7.1 Claim (SKIP LOCKED + lease + fencing)

```sql
with due as (
  select j.id
  from delivery_jobs j
  where (j.state in ('pending','retrying') and j.next_attempt_at <= now())
     or (j.state = 'in_progress' and j.locked_until < now())        -- stale lease recovery
  order by j.next_attempt_at
  limit $1
  for update skip locked
)
update delivery_jobs j
set state = 'in_progress',
    lease_id = gen_random_uuid(),
    locked_by = $2,
    locked_until = now() + make_interval(secs => $3),
    attempt_count = j.attempt_count + 1,
    updated_at = now()
from due where j.id = due.id
returning j.*;
```

- Lease length = `timeout_ms * 2 + 10 s` (always > max request time).
- Every completion `update ... where id = $1 and lease_id = $2`. **0 rows → lease lost** (another worker took over) → result discarded, attempt logged as `lease_lost`. This prevents a zombie worker from overwriting state.
- A job whose stale lease is reclaimed counts that crashed attempt (attempt_count already incremented) → a poison message that crashes workers still reaches DLQ.

### 7.2 Worker loop

- `LISTEN delivery_wakeup` + poll every 1 s fallback (configurable).
- Batch claim size = free slots (global concurrency default 32).
- Per-destination in-flight cap (`max_in_flight`) enforced in-process; excess claimed jobs are released with `next_attempt_at = now() + 1s` without consuming an attempt (attempt_count decremented in same update).
- Graceful shutdown on SIGTERM: stop claiming, wait up to 30 s for in-flight, then exit (unfinished leases expire and are reclaimed).

### 7.3 Send

Request: `POST` to `target_url ?? destination.url`, body = **exact stored bytes**, headers:

| Header | Value |
|---|---|
| `content-type` | original |
| `webhook-id` | event id (Standard Webhooks) |
| `webhook-timestamp` | unix seconds |
| `webhook-signature` | `v1,` + base64(HMAC-SHA256(outbound secret, `${id}.${ts}.${body}`)) |
| `x-hookwarden-delivery-id` | job id |
| `x-hookwarden-attempt` | attempt number |
| `x-hookwarden-source` | `webhook` \| `recovered` \| `replay` \| `remediation` \| `alert` |
| `x-hookwarden-event-type` | event type |
| forwarded | each header in `forward_headers` (e.g. original `x-razorpay-signature`) |
| `traceparent` | current span |

Hosts verify `webhook-signature` with any Standard Webhooks library (documented in integration guide). Original provider signature also passed through so hosts can keep existing verification for non-recovered events.

### 7.4 Outcome classification

| Result | Action |
|---|---|
| 2xx | `succeeded`, reset destination failure counter |
| 408, 429, 5xx, timeout, network error | retry; 429/503 honor `Retry-After` (capped at backoff cap) |
| 410 | `dead` immediately (destination says gone) |
| other 4xx | `dead` immediately unless `retry_on_4xx` |
| SSRF blocked | `dead` immediately, outcome `ssrf_blocked` |
| attempts exhausted | `dead` (DLQ) + alert |

Backoff: jittered, `delay = uniform(base/2, min(cap, base * 2^(attempt-1)))`. Defaults (base 5 s, cap 1 h, 12 attempts) retry for roughly 1–4 h; raise `max_attempts`/`backoff_cap_ms` per destination for longer windows. During an outage the circuit breaker (§7.5) defers the backlog **without consuming attempts**, so long outages don't exhaust retries. Pure function, unit-tested.

Redirects: not followed (3xx = failure, `http_error`). Avoids SSRF via redirect.

Response snippet: first 4 KiB, decoded as UTF-8 with replacement; response headers stored (allowlist).

### 7.5 Circuit breaker (per destination, stored in DB)

- `consecutive_failures >= 10` (configurable) → `open`, `circuit_opened_at = now()`.
- While open: jobs for that destination claimed are re-scheduled to `opened_at + cooldown` (default 60 s, doubling to 10 min) **without consuming an attempt**; attempt row `circuit_open` not written (avoid noise) — counter metric instead.
- After cooldown → `half_open`: one job allowed (row-level `update ... where circuit_state='half_open'` claim of probe slot). Success → `closed`; failure → `open` again.
- Effect: target outage doesn't burn all retries; backlog drains at controlled rate (`max_in_flight`) when it recovers.

### 7.6 SSRF protection

Validation at config time **and** at connect time:
1. URL must be `https:` (or `http:` when `allow_private_network` or `ALLOW_HTTP_DESTINATIONS=true`).
2. Reject userinfo in URL, non-default weird ports list optional.
3. Resolve all A/AAAA records; **every** address must be public. Blocked ranges (`ipaddr.js` range + explicit CIDRs): unspecified, loopback (127/8, ::1), private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16 incl. **169.254.169.254**, fe80::/10), CGNAT 100.64/10, multicast, broadcast, reserved, 0/8, IPv4-mapped IPv6 of any blocked v4, NAT64 64:ff9b::/96 of blocked v4, `fd00:ec2::254`, documentation ranges.
4. Connect to the **already validated IP** (custom `lookup` in undici `Agent`) → defeats DNS rebinding (TOCTOU).
5. Escape hatch: `allow_private_network` per destination (admin only, audited) and replay-to-localhost requires `ALLOW_PRIVATE_REPLAY=true` **and** admin role.

---

## 8. Gap detector (missing-webhook recovery)

Goal: detect events the provider should have sent but Hookwarden never received; detect "webhooks disabled at provider".

### 8.1 Razorpay sweep

Task `gap_sweep:<connection>` every 1 min:

1. Window: from `swept_until - overlap(5 min)` to `now() - settle_delay`, chunked by `window_size`. First run: `now() - lookback`.
2. For each chunk: `GET /v1/payments?from=<unix>&to=<unix>&count=100&skip=<n>` (Basic auth key_id:key_secret), paginate until < 100 rows. Refunds: `GET /v1/refunds?from&to&count&skip`.
3. Map entities → expected events:
   - payment `captured` → `payment.captured:<pay_id>`
   - payment `failed` → `payment.failed:<pay_id>`
   - refund `processed` → `refund.processed:<rfnd_id>`
   - (configurable list `event_types`; unsupported ones ignored with warning)
4. Bulk check: `select dedupe_key from events where endpoint_id = $1 and dedupe_key = any($2)`.
5. Missing → upsert `gap_findings` (status `open`). If `auto_recover`: synthesize event + insert into `events` (`source='recovered'`, dedupe_key = natural key, `on conflict do nothing`) + jobs, in one TX; set finding `recovered`.
6. Advance `swept_until` only after the chunk fully processed (crash-safe, re-sweeps are idempotent).
7. Later, if a real webhook for an open finding arrives, ingest marks the finding `late_webhook_arrived` (lookup by natural key in same TX).

Synthesized body: Razorpay-shaped JSON `{"entity":"event","account_id":null,"event":"payment.captured","contains":["payment"],"payload":{"payment":{"entity":{...api entity...}}},"created_at":<unix>,"hookwarden_recovered":true}`. No provider signature exists → host verifies Hookwarden's `webhook-signature`; `x-hookwarden-source: recovered` lets host apply extra checks.

### 8.2 Rate safety (protect live checkout quota)

- Token bucket per connection: `rate_budget_per_min` (default 30 req/min).
- On 429: honor `Retry-After` if present, else exponential pause; `throttle_factor *= 0.5` (min 0.1); recovers +10% per clean minute.
- Hard cap per sweep run (e.g. 200 requests); remaining windows continue next run.
- Client is **GET-only by construction** (method allowlist in client wrapper; any non-GET throws). Note: verify whether your PSP supports restricted/read-only keys; if not, the GET-only client + egress allowlist + separate key are the mitigation. Documented in `security.md`.

### 8.3 Disabled-webhook detection

Per connection, rolling 30-min window: if expected events ≥ 5 and received ratio < 20 % → alert `webhooks_likely_disabled` (critical), with link to provider dashboard instructions. Also alert if an endpoint receives zero events for `silence_alert_after` (configurable, off by default).

Note: Razorpay settlement/recon APIs are **not** used (T+2, excludes unsettled payments).

---

## 9. Workflow reconciler

### 9.1 Flow definition (YAML, zod-validated)

```yaml
name: order_fulfillment
version: 1
description: Payment → app order → supplier order → shipment

sources:
  store:     { type: postgres, dsnEnv: STORE_DB_READONLY_URL, statementTimeoutMs: 3000 }
  razorpay:  { type: razorpay, connection: rzp-live }
  tpl:       { type: http, baseUrl: "https://api.3pl.example", headers: { authorization: "env:TPL_TOKEN" }, rateBudgetPerMin: 60 }
  inbox:     { type: hookwarden_events, endpoint: razorpay-live }
  reports:   { type: checkpoints }

anchor:
  source: store
  query: |
    select id::text as key, razorpay_order_id, net_paid_paise, created_at as started_at
    from orders
    where created_at >= $1 and created_at < $2 and status <> 'cancelled'
  discoverEvery: 1m
  closeAfter: 7d

steps:
  - key: payment_captured
    graceWindow: 2m
    severity: critical
    probe:
      source: razorpay
      op: order_payments                   # GET /v1/orders/:id/payments
      params: { orderId: "{{anchor.razorpay_order_id}}" }
    assert:
      money_parity:                        # sum(captured) - sum(refunded) == expected
        expected: "{{anchor.net_paid_paise}}"

  - key: webhook_received
    after: [payment_captured]
    graceWindow: 10m
    severity: warning
    probe:
      source: inbox
      dedupeKeyPrefix: "payment.captured:"
      match: { path: "$.payload.payment.entity.order_id", equals: "{{anchor.razorpay_order_id}}" }
    assert: { exists: true }

  - key: supplier_order_placed
    after: [payment_captured]
    graceWindow: 15m
    severity: critical
    probe:
      source: store
      query: select supplier_order_id from orders where id = $1
      params: ["{{anchor.key}}"]
    assert: { not_null: supplier_order_id }
    blindSpot:                             # crash before saving supplier id
      checkpoint: { source: reports, step: supplier_order_placed }
      onStartedWithoutResult: manual_check
    remediations:
      - action: retry_supplier_order
        description: Ask host app to re-submit supplier order (idempotent by order id)

  - key: supplier_confirmed
    after: [supplier_order_placed]
    graceWindow: 30m
    severity: warning
    probe:
      source: tpl
      request: { method: GET, path: "/orders/{{steps.supplier_order_placed.observed.supplier_order_id}}" }
    assert: { in: { path: "$.status", values: [CONFIRMED, PACKED, SHIPPED, DELIVERED] } }

  - key: shipped
    after: [supplier_confirmed]
    graceWindow: 48h
    severity: warning
    probe:
      source: tpl
      request: { method: GET, path: "/orders/{{steps.supplier_order_placed.observed.supplier_order_id}}" }
    assert: { in: { path: "$.status", values: [SHIPPED, DELIVERED] } }

remediationTarget:
  url: "https://store.example.com/hookwarden/remediate"
  secretEnv: STORE_REMEDIATION_SECRET
```

Rules:
- `watch: true` on a step keeps re-checking it after it passed, until `closeAfter`; a later failure opens a violation (e.g. money parity broken by an out-of-band refund).
- Templates (`{{...}}`) are only substituted into **bound parameters / URL path segments (URL-encoded) / JSON values** — never into SQL text. Validated at load.
- Assertions available: `exists`, `not_null`, `equals`, `in`, `gte`, `lte`, `count_gte`, `money_parity`. JSONPath subset (`$.a.b[0].c`) implemented in-house (no eval).
- Probe sources: `postgres` (read-only), `razorpay` (GET-only ops: `order_payments`, `payment`, `refunds_for_payment`), `http` (GET only), `hookwarden_events`, `checkpoints`, `attestation` (§20, signed state from a partner).
- Flow upload: `POST /api/v1/flows` with YAML → validate → **dry-run** against last N anchors (no state written) → store as new version → activate (admin).

### 9.2 Step state machine

```
waiting ──(all `after` steps ok)──▶ in_flight ──(probe pass)──▶ ok
                                       │
                                       └─(now > deadline_at, probe fail)──▶ violated ──(probe pass)──▶ auto_resolved
                                                                              │
                                                                              ├─(operator ack)──▶ acknowledged
                                                                              └─(remediation delivered + pass)──▶ ok/auto_resolved
blindSpot: checkpoint 'started' w/o result past deadline ──▶ manual_check
probe error (timeout, 5xx) → evidence 'error', status unchanged, retry next check (never a violation by itself;
  repeated errors > N → 'unknown' warning alert "probe unhealthy")
```

- `deadline_at = became_eligible_at + graceWindow` (first step: anchor `started_at` + grace).
- Within grace a failing probe is **normal lag** → stays `in_flight`, no alert.
- Instance `completed` when all steps `ok`/`auto_resolved`/`acknowledged`; `closed` when `closes_at` passes (open violations closed with `instance_closed`).

### 9.3 Scheduling

- `flow_discover:<flow>` task: query anchors in `[last_discovered - overlap, now)`, `insert ... on conflict do nothing` into `flow_instances` with step rows.
- Instance checks: claim due instances (`next_check_at <= now()`) with SKIP LOCKED + lease (same pattern as jobs). Evaluate eligible steps in dependency order. Next check = min(nearest deadline, adaptive interval: 30 s for young instances → 15 min for long steps), jittered.
- Probe results cached per check (same probe+params reused across steps).
- Each probe writes an `evidence` row (observed data redacted & capped at 8 KiB).

### 9.4 Alerts

Channels configured via env/API: Slack incoming webhook, generic webhook, SMTP email. Alerts are enqueued as `delivery_jobs(kind='alert')` → same retries/SSRF/attempt log. Dedupe: one alert per violation open; reminder every `ALERT_REPEAT` (default 6 h) while open; resolution notice on auto-resolve. Alert types: `violation_opened`, `violation_resolved`, `gap_detected`, `webhooks_likely_disabled`, `dlq_entry`, `probe_unhealthy`.

---

## 10. Remediation & security model

### 10.1 Remediation flow

1. Operator opens violation → sees evidence timeline → picks a remediation defined in the flow.
2. `POST /violations/:id/remediations` → `proposed` (payload: `{ remediation_id, action, flow, anchor_key, step, evidence_summary }`).
3. Admin approves (`REQUIRE_TWO_PERSON_APPROVAL=true` → approver ≠ proposer) → `approved` → enqueue `delivery_jobs(kind='remediation')` to `remediationTarget` with `idempotency-key: <remediation id>` + Standard Webhooks signature.
4. Host app performs the fix itself (idempotently) and returns 2xx → `delivered`. Reconciler re-checks; violation closes as `remediated` when probe passes.

Hookwarden **never** holds write credentials for host DB or refund/mutating PSP access.

### 10.2 Auth & RBAC

- Bearer tokens: `hw_` + base64url(32 random bytes). Stored as SHA-256 hash. Shown once at creation.
- Bootstrap: `hookwarden token create --name admin --role admin` (CLI, needs DB access).
- Roles: `viewer` (read), `operator` (replay, retry, ack, propose), `admin` (config, tokens, approve, private replay, flow activation), `reporter` (checkpoints POST only).
- UI login: paste token → server sets `httpOnly; Secure; SameSite=Strict` signed session cookie (8 h); CSRF double-submit token on state-changing forms.
- Every mutating API call → `audit_log`.

### 10.3 Secrets at rest

- Endpoint secrets, outbound secrets, PSP credentials: AES-256-GCM, random 96-bit nonce, AAD = `table:id:column`. Format `v1|keyId|nonce|ciphertext|tag`.
- Master key from `HOOKWARDEN_MASTER_KEY` (base64 32 bytes) or file path; `keyId` enables rotation (`hookwarden keys rotate` re-encrypts).
- `KeyProvider` interface: `local` (env/file) implemented; `oci-vault` adapter implemented in M9 (wrap/unwrap data key via OCI KMS) — optional.
- Payload bodies are stored plaintext by default (documented); optional payload encryption flag `ENCRYPT_PAYLOADS=true` uses same box (costs searchability). 

### 10.4 Other hardening

- Log redaction: secrets, `authorization`, signature headers, configured JSON paths (e.g. `card`, `email`, `contact`) masked in UI and logs (`REDACT_PATHS`).
- Host DB probe connection: `SET default_transaction_read_only = on`, `statement_timeout`, separate pool (max 2), recommend DB user with `SELECT` only on needed tables.
- HTTP security headers on UI (CSP strict, no inline script, frame-ancestors none).
- Container: non-root user, read-only root FS, no shell in final image (distroless).
- Dependencies: `npm audit` gate + Dependabot + CodeQL + Trivy image scan in CI.

---

## 11. Operator API (`/api/v1`, JSON, OpenAPI at `/docs`)

| Method & path | Role | Purpose |
|---|---|---|
| `GET/POST /endpoints`, `GET/PATCH/DELETE /endpoints/:id` | admin (GET: viewer) | manage endpoints |
| `POST /endpoints/:id/secrets/rotate` | admin | add new secret, keep old for grace period |
| `GET/POST /endpoints/:id/destinations`, `PATCH/DELETE /destinations/:id` | admin | manage destinations |
| `GET /events?endpoint&type&source&since&until&cursor&limit` | viewer | list (keyset pagination) |
| `GET /events/:id` | viewer | headers, body (base64 + pretty JSON if valid, redacted) |
| `GET /events/:id/jobs`, `GET /jobs/:id/attempts` | viewer | delivery history |
| `POST /events/:id/replay` `{destinationId?, targetUrl?}` | operator (targetUrl private: admin) | new `replay` job |
| `GET /jobs?state=dead&endpoint&cursor` | viewer | DLQ |
| `POST /jobs/:id/retry`, `POST /jobs/retry` `{filter, limit}` | operator | requeue dead jobs (bulk capped) |
| `POST /jobs/:id/cancel` | operator | cancel pending/retrying |
| `GET/POST /psp-connections`, `PATCH /psp-connections/:id` | admin | gap detector config |
| `GET /gaps?status`, `POST /gaps/:id/recover`, `POST /gaps/:id/ignore` | viewer / operator | gap findings |
| `GET/POST /flows`, `POST /flows/:name/versions/:v/activate`, `POST /flows/dry-run` | viewer / admin | flows |
| `GET /flows/:name/instances?status&cursor`, `GET /instances/:id` (timeline) | viewer | reconciliation |
| `GET /violations?open`, `POST /violations/:id/ack` | viewer / operator | violations |
| `POST /violations/:id/remediations`, `POST /remediations/:id/approve|reject` | operator / admin | remediation |
| `POST /checkpoints` | reporter | host-reported checkpoints |
| `GET/POST/DELETE /tokens` | admin | API tokens |
| `GET /audit` | admin | audit log |
| `GET /stats` | viewer | dashboard numbers |

Errors: RFC 9457 `application/problem+json`.

Unauthenticated: `POST /in/:slug`, `GET /healthz`, `GET /readyz`, `GET /metrics` (optionally separate port `METRICS_PORT` / bearer).

### 11.1 UI pages

Dashboard (ingest rate, queue depth, oldest due job age, DLQ size, open gaps, open violations) · Events (filter, detail with headers/body/attempt timeline, replay dialog with "configured destination" or "custom URL") · DLQ (bulk retry) · Gaps · Flows → Instances → **Evidence timeline** (swimlane per step, grace window bars) · Violations (ack, propose, approve) · Settings (endpoints, destinations, secrets rotate, PSP connections, tokens) · Audit.

### 11.2 CLI

```
hookwarden migrate [--dry-run]
hookwarden token create|list|revoke
hookwarden endpoint create --slug razorpay-live --provider razorpay --secret-env RZP_WEBHOOK_SECRET
hookwarden destination add --endpoint razorpay-live --url https://app.example.com/webhooks/razorpay
hookwarden events list|show <id>
hookwarden replay <eventId> [--to http://localhost:3000/webhook]
hookwarden dlq list|retry [--all --endpoint x]
hookwarden flow validate|dry-run|apply <file.yaml>
hookwarden keys rotate
```

---

## 12. Observability

Metrics (Prometheus):
- `hookwarden_ingest_requests_total{endpoint,result}` (accepted, duplicate, bad_signature, too_large, db_error)
- `hookwarden_ingest_duration_seconds` histogram (receive → commit)
- `hookwarden_delivery_attempts_total{destination,outcome}`, `hookwarden_delivery_duration_seconds`
- `hookwarden_jobs{state}` gauge, `hookwarden_oldest_due_job_age_seconds`, `hookwarden_dlq_size`
- `hookwarden_circuit_state{destination}`
- `hookwarden_gaps_detected_total{connection,event_type}`, `hookwarden_psp_requests_total{connection,status}`, `hookwarden_psp_throttle_factor`
- `hookwarden_violations_open{flow,step,severity}`, `hookwarden_probe_errors_total{source}`
- `hookwarden_lease_lost_total`, `hookwarden_scheduler_task_duration_seconds{task}`

Tracing: spans `ingest.receive → ingest.verify → ingest.persist`, `delivery.claim → delivery.send`, `gap.sweep`, `reconcile.check → probe.*`. Event id + trace id stored in event headers metadata for correlation; `traceparent` sent to destinations.

Logs: pino JSON, request id, event id, job id; redaction (§10.4).

Health: `/healthz` = process alive; `/readyz` = DB query ok + migrations current + (worker) loop heartbeat < 30 s.

Grafana dashboard JSON + Prometheus alert rules: DLQ growing, oldest due job > 5 min, ingest 5xx > 1 %, webhooks_likely_disabled, open critical violations.

---

## 13. Testing strategy

### 13.1 Local Postgres (this machine has no Docker/Postgres)

- `npm run db:dev` → starts **embedded-postgres** (npm package, real Postgres binaries) on port 5433 with data in `.data/pg`.
- Tests use a per-file fresh schema/database created from migrations.
- CI uses `postgres:17` service container. Recommend installing Docker Desktop for the full sandbox demo.

### 13.2 Unit tests

- HMAC for every provider: valid, tampered body (1 byte), wrong secret, missing header, malformed header, length mismatch, rotated secret, stale timestamp (Stripe/Standard).
- Dedupe key derivation per provider/strategy.
- Backoff: bounds, monotonic cap, jitter distribution (property test with seeded RNG).
- Outcome classification table.
- SSRF classifier: table of ≥ 40 addresses (RFC1918, loopback v4/v6, 169.254.169.254, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `0.0.0.0`, `100.64.0.1`, `fd00::1`, `64:ff9b::a9fe:a9fe`, decimal/octal IP forms `http://2130706433/`, `http://0x7f.1/`, public IPs allowed).
- Flow YAML validation (bad templates in SQL rejected, cycles in `after` rejected, unknown sources).
- Assertion evaluators, JSONPath subset, money parity with multiple partial captures/refunds.
- Step state machine transitions (pure function, fake clock).
- Secret box encrypt/decrypt, AAD mismatch fails, key rotation.

### 13.3 Integration tests (real Postgres)

- Ingest: 202 + rows in one TX; duplicate → 200 + `duplicate_count`; DB down (pool pointed at closed port / killed connection) → 503 and **no** partial rows; payload too large → 413.
- Atomicity: force failure between event insert and job insert (fault hook) → nothing committed.
- Claiming: 10 concurrent claimers on 1 000 jobs → each job claimed exactly once.
- Stale lease: claim, don't complete, advance `locked_until` past → another worker reclaims; original completion with old `lease_id` updates 0 rows.
- Backoff scheduling and DLQ after `max_attempts`; Retry-After honored.
- Circuit breaker open → no attempts consumed → half-open probe → close.
- Gap sweep against mock PSP: missing events flagged; auto-recover injects; late webhook marks finding; overlap re-sweep idempotent; 429 → throttle.
- Reconciler: grace window (no violation inside window), violation after, auto-resolve, blind-spot → manual_check, instance close.
- Remediation: two-person rule, idempotency key reused on retry.
- Auth: each role allowed/denied on every route (table-driven).

### 13.4 Fault-injection sandbox (`docker compose -f docker-compose.sandbox.yml up`, also runnable without Docker via `npm run sandbox`)

Services:
- **mock-psp**: Razorpay-compatible subset (`/v1/payments`, `/v1/refunds`, `/v1/orders/:id/payments`), creates payments, sends signed webhooks to Hookwarden. Chaos knobs (HTTP admin API): `disableWebhooks`, `dropWebhookRate`, `rate429`, `latencyMs`, `outOfBandRefund(paymentId)`.
- **mock-store**: host app with its own Postgres DB; receives Hookwarden deliveries (verifies Standard Webhooks signature), creates orders, calls flaky-3pl. Knobs: `crashBetweenDbAndSupplier`, `downFor(seconds)`, `slowMs`; exposes remediation endpoint.
- **flaky-3pl**: supplier API. Knobs: `dropAfter200Rate` (default 10 %), `shipDelay`, `rate429`.
- **traffic generator**: creates N orders/minute.
- Prometheus + Grafana + Jaeger (optional profile).

### 13.5 End-to-end failure scenarios (automated, `npm run test:e2e`, each asserts **zero silent loss**)

| # | Scenario | Pass criteria |
|---|---|---|
| E1 | Target down 2 min while 200 webhooks arrive | All 202; all stored; retries logged; all delivered after recovery; 0 DLQ |
| E2 | `kill -9` worker mid-delivery (target holds requests) | Leases expire; other/restarted worker delivers; each event delivered ≥1, attempt history shows `lease_lost`/reclaim |
| E3 | Same event sent 2× / 5× concurrently | 1 event row, 1 job per destination, `duplicate_count` correct |
| E4 | Destination returns 500 forever → DLQ → operator replays to local receiver | DLQ entry; replay job succeeds; attempts + audit log recorded |
| E5 | PSP disables webhooks for 30 payments | Gaps detected within 2 sweeps; `webhooks_likely_disabled` alert; auto-recovered events delivered with `x-hookwarden-source: recovered` |
| E6 | Store crashes between DB write and supplier call | `supplier_order_placed` violated after grace; remediation approved → store retries → auto-resolve |
| E7 | 3PL drops 10 % of orders after 200 OK | Exactly the dropped orders violate `supplier_confirmed`; others OK |
| E8 | Out-of-band refund in PSP | `payment_captured` money parity violation |
| E9 | PSP 429 storm | Poller backs off, never exceeds budget, completes later; no false gaps |
| E10 | Postgres unavailable during ingest | 503 returned, no 2xx; provider retry succeeds after DB back |
| E11 | DNS rebinding / redirect to 169.254.169.254 | Delivery blocked `ssrf_blocked`, never connects |
| E12 | Normal lag (shipment at 40 h, grace 48 h) | No violation, no alert |

### 13.6 Load benchmark

`npm run bench`: autocannon against `/in/:slug` (1 KiB signed payload) on a 2 vCPU VM; publish p50/p95/p99 and throughput, plus delivery throughput with 4 workers. **Publish measured numbers only.**

---

## 14. Deployment & CI/CD

### 14.1 Docker

- Multi-stage `Dockerfile`: `node:24` build → `gcr.io/distroless/nodejs24-debian13:nonroot` runtime (or `node:24-slim` + non-root if distroless not available). Healthcheck uses `/healthz`.
- `docker-compose.yml`: postgres:17, `migrate` (one-shot), `api`, `worker` (×2), `scheduler`.
- `docker-compose.sandbox.yml`: adds mock-psp, mock-store (+ its db), flaky-3pl, traffic, prometheus, grafana, jaeger.

### 14.2 GitHub Actions

- `ci.yml` (PR + main): install → typecheck → lint → unit → integration (postgres service) → e2e → coverage report (≥ 85 % lines on core modules) → docker build → Trivy scan (fail on HIGH/CRITICAL fixable).
- `codeql.yml`: JS/TS analysis weekly + PR.
- `release.yml` (tag `v*`): multi-arch image (amd64/arm64 — arm64 for OCI Ampere) to GHCR, SBOM (syft), provenance attestation, GitHub Release with changelog.
- Dependabot for npm + actions + docker.

### 14.3 OCI Terraform (`deploy/terraform/oci`)

- VCN, public subnet (LB), private subnet (app), NSGs (LB → app 8080 only; app → DB 5432; egress allowlist note).
- Compute: Ampere A1 Flex (Always Free eligible shapes) running docker compose via cloud-init, **or** OKE optional (documented, not default).
- Database: OCI Database with PostgreSQL (managed) **or** Postgres on a block volume (cheap path) — variable switch.
- OCI Vault + key for `HOOKWARDEN_MASTER_KEY` wrapping (uses `oci-vault` KeyProvider).
- Flexible Load Balancer with TLS (certificate via OCI Certificates or bring-your-own).
- Outputs: ingest URL, UI URL.
- `terraform validate` + `tflint` in CI (no apply in CI).

### 14.4 Operations docs

Backup/restore (pg_dump + PITR on managed), upgrade (migrate job before rollout, migrations backward-compatible for one version), retention tuning, scaling guidance, runbooks for each alert.

---

## 15. Milestones & checklists

Each milestone: code + tests + docs for that part, ends with `npm run typecheck && npm run lint && npm test` green, and a git commit. Order is chosen so the repo is demo-able early.

### M0 — Foundation
- [x] `git init`, Apache-2.0 LICENSE, README stub, `.gitignore`, `.editorconfig`
- [x] `package.json` (ESM, Node ≥ 24), `tsconfig` strict, ESLint + Prettier, vitest
- [x] Config module (zod env schema, `.env.example`)
- [x] Logger (pino + redaction), uuidv7, error types
- [x] DB pool, `tx()` helper, migration runner (advisory lock + checksums), `0001_init.sql` (all tables §5)
- [x] embedded-postgres dev script + test harness (fresh DB per test file)
- [x] `main.ts` role dispatch, `/healthz`, `/readyz`, graceful shutdown
- [x] CI skeleton (typecheck, lint, unit, integration with postgres service) — runs on first push to GitHub
- **Done when:** `npm run db:dev && npm run migrate && npm test` green locally and in CI.

### M1 — Ingest & vault
- [x] Raw-body parser + per-endpoint body limit
- [x] Signature providers: razorpay, github, stripe, standard_webhooks, generic_hmac (+ rotation)
- [x] Dedupe strategies; upsert with `xmax = 0` trick
- [x] Transactional event + jobs insert, NOTIFY, 202/200/401/404/410/413/503 mapping
- [x] `rejected_requests` (rate-limited), per-IP rate limit
- [x] Secret box (AES-256-GCM) + local KeyProvider
- [x] CLI: `endpoint create`, `destination add`, `token create`
- [x] Tests: §13.2 HMAC/dedupe/secret box, §13.3 ingest + atomicity
- **Done when:** signed curl → 202, duplicate → 200, tampered → 401, DB down → 503 (tests prove).

### M2 — Delivery engine
- [x] Claim SQL with SKIP LOCKED, lease, fencing; stale lease recovery
- [x] Worker loop (LISTEN + poll), concurrency, per-destination cap, graceful shutdown
- [x] SSRF guard (classifier + pinned DNS lookup in undici), no redirects
- [x] Standard Webhooks outbound signing + header forwarding (traceparent added in M7)
- [x] Outcome classification, backoff + jitter, Retry-After, DLQ
- [x] Circuit breaker (DB-backed, half-open probe)
- [x] Attempt log with response snippet
- [x] Tests: concurrency claim, stale lease, fencing, backoff, DLQ, circuit, SSRF table
- **Done when:** E1–E3 scenarios pass in integration form.

### M3 — Operator API, UI, CLI, auth, audit
- [x] Token auth, RBAC middleware, audit log
- [x] REST routes §11 for endpoints/destinations/events/jobs/replay/retry/tokens/audit/stats
- [x] OpenAPI 3.1 generated from zod schemas (`/api/v1/openapi.json`), problem+json errors
- [x] UI: login, dashboard, events, event detail, DLQ, settings, audit (CSP, CSRF)
- [x] Replay to configured destination or custom URL (private URL gated)
- [x] CLI: events, replay, dlq, token list/revoke
- [x] Tests: RBAC table, replay flow, E4
- **Done when:** operator can find a DLQ event in UI, replay to `http://localhost:4000`, see attempt history.

### M4 — Gap detector
- [x] Razorpay GET-only client (payments, refunds, order payments), token bucket, 429 adaptive throttle
- [x] Sweep task with windows, overlap, high-water mark (full re-check pass every 5 min + incremental tail between passes; half-open windows)
- [x] Natural-key matching, findings, auto-recover synthesizer, late-webhook resolution (ignored findings are never auto-recovered)
- [x] Disabled-webhook detector (ratio signal → UI banner + warning log; alert channel wired in M6)
- [x] mock-psp (API subset + webhook sender + chaos knobs; counts non-GET calls to prove read-only)
- [x] API + UI page for gaps; CLI (`psp add/list/set/sweep`, `gaps list/recover/ignore`)
- [x] Tests: sweep correctness, idempotent re-sweep, late capture, throttle, request cap, pagination, E5, E9
- **Done when:** disabling webhooks in mock-psp produces findings + recovered deliveries + alert. (Alert via M6 reconciler: `webhooks_likely_disabled`.)

### M5 — Workflow reconciler (invariant engine)
- [x] Flow YAML schema (zod), template safety, DAG validation, versioning, dry-run
- [x] Probe sources: postgres (read-only tx + statement timeout), razorpay, http GET (SSRF-pinned), hookwarden_events, checkpoints
- [x] Assertions + JSONPath subset + money parity
- [x] Scheduler task table runner (SKIP LOCKED) — also used by M4/retention (built in M4)
- [x] Instance discovery, claim/lease, step state machine, deadlines, adaptive next check
- [x] Evidence recording (redacted, capped, only on change), violations open/auto-resolve/ack, instance close
- [x] `watch: true` steps keep being checked after they pass (catches E8 out-of-band refunds)
- [x] Checkpoints API (reporter role)
- [x] UI: flows, instances, evidence timeline, violations; CLI `flow validate/upload/activate/list/discover`, `violations list/ack`
- [ ] mock-store + flaky-3pl + traffic generator → moved to M8 (sandbox); tests use a real host DB + programmable 3PL mock
- [x] Tests: state machine (fake clock), E6 (detection part: manual_check + violation), E7 (lagging 3PL violates only its order), E8, E12 (lag within grace), lease fencing
- **Done when:** sandbox shows violations only for injected faults, none for normal lag. (Integration test proves it for 5 scripted orders; the sandbox demo lands in M8.)

### M6 — Remediation & alerts
- [x] Remediation propose/approve/reject, two-person rule, idempotency key (= remediation id)
- [x] Outbound remediation via delivery engine (signed with the flow's `secretEnv`); violation closes `remediated`
- [x] Alert channels (Slack, signed webhook), reconciled alerts: fire once, reminders, resolve notices
- [ ] SMTP email channel → deferred (use a webhook→email relay meanwhile); documented in README
- [x] Alert conditions: violations, gaps, webhooks_likely_disabled, DLQ entries, unhealthy probes
- [x] System endpoint for internal messages (never ingests, never listed/editable)
- [x] Tests: E6 full loop, alert dedupe/reminder/resolve, two-person rule, signatures verified with the inbound verifier
- **Done when:** E6 passes end-to-end. ✔ (`test/integration/remediation.test.ts`)

### M7 — Observability
- [x] Prometheus metrics §12 on a separate port (`METRICS_PORT`, default 9464); state gauges read from Postgres (same value on every replica)
- [x] OpenTelemetry tracing + OTLP/HTTP exporter (off unless `OTEL_EXPORTER_OTLP_ENDPOINT`); traceparent stored on the event so ingest → queue → delivery is one trace; `traceparent` sent to destinations
- [x] Grafana dashboard JSON + Prometheus alert rules + runbooks (`deploy/observability`, `docs/runbooks.md`)
- [x] Tests: exposition format, separate listener, cross-queue trace with parent/child spans
- **Done when:** sandbox Grafana shows live ingest/delivery/violations; Jaeger shows ingest→deliver trace. (Trace linkage proven in tests; visual check needs the Docker sandbox in M8/M9.)

### M8 — Sandbox & full E2E suite
- [x] `docker-compose.sandbox.yml` (Postgres, Prometheus with alert rules, provisioned Grafana, Jaeger) and no-Docker `npm run sandbox` (embedded Postgres, live traffic, printed chaos commands). Compose file written but not run here (no Docker on the dev machine).
- [x] Shared `sandbox/world.ts`: Hookwarden + mock PSP + mock shop (Standard Webhooks receiver, checkpoints, crash knobs, remediation endpoint) + flaky mock 3PL
- [x] Scenario runner E1–E12 (`npm run test:e2e`, verbose report; `test/e2e/*.e2e.test.ts`, 15 tests)
- [x] `npm run demo`: guided five-chapter story on a simulated clock, prints URLs + token, UI stays up
- [x] Retention task (batched deletes, keeps DLQ/undelivered/active, migration 0007 FK indexes) + tests
- [x] Load benchmark script (`npm run bench`) + recorded results in `docs/benchmarks.md`
- **Done when:** `npm run test:e2e` passes all 12 scenarios in CI. (Passes locally; added to CI workflow.)

### M9 — Deployment
- [x] Production Dockerfile (distroless `nonroot`, `--ignore-scripts` install, healthcheck), `docker-compose.yml` (migrate one-shot → api, 2 workers, scheduler; read-only, cap_drop ALL). Prod dependency tree verified locally (CLI, migrate, server boot from `dist`); image build itself runs in CI (no Docker here).
- [x] Release workflow (GHCR amd64+arm64, buildx SBOM + provenance, attest-build-provenance, SPDX on the release), CodeQL (security-extended), Trivy image scan in CI, Dependabot (npm, actions, docker, terraform)
- [x] Terraform OCI module `deploy/terraform/oci` (VCN, NSGs, NAT/service gateway, A1 Flex + cloud-init, managed or self-hosted Postgres, Vault + generated data key without plaintext, dynamic group + KEY_DECRYPT-only policy, flexible LB with TLS + redirect). `terraform validate` + `tflint` pass locally (Terraform 1.17.3, OCI provider 7.32) and run in CI.
- [x] `oci-vault` KeyProvider (envelope: unwrap at boot via instance/resource principal or config file; OCI SDK optional, lazy-loaded) + `hookwarden keys generate|rotate` (re-encrypt all secrets) + tests
- **Done when:** tagged release produces image; Terraform validates; doc walk-through deploys to OCI. (Terraform validates; release + live OCI apply not yet exercised: needs a pushed repo and a tenancy. Walk-through in `docs/deploy-oci.md`.)

### M10 — Docs & polish
- [x] README: problem, 60-second demo (real `npm run demo` transcript instead of GIF), architecture diagram, quick start, comparison table (honest)
- [x] `docs/architecture.md`, `integration-guide.md` (verify Standard Webhooks in Node/Python/Go), `flows.md`, `operations.md`, `security.md` (threat model), ADRs (Postgres-only queue, read-only reconciler, natural-key dedupe, no auto-fix)
- [x] SECURITY.md, CONTRIBUTING.md, CHANGELOG, issue templates
- **Done when:** a stranger can clone, run demo, and understand in 5 minutes.

### M11 — State Attestation Protocol (§20)
- [ ] Spec `docs/spec/state-attestation-v0.md` (data model, signing, discovery, errors, versioning, security considerations)
- [ ] JSON Schemas + test vectors (`docs/spec/vectors/*.json`)
- [ ] Reference SDK `packages/attest` (publish + verify, Ed25519, JWKS-style key discovery, key rotation)
- [ ] `attestation` probe source in reconciler (verify signature, freshness, key id) + `attestations` table
- [ ] mock-psp, mock-store, flaky-3pl expose attestation endpoints; sandbox demo "three companies agree / disagree"
- [ ] E13: partner attests `SHIPPED` but carrier attests `NOT_FOUND` → cross-party violation with both signed proofs in evidence
- [ ] E14: forged / expired / wrong-key attestation rejected, never counted as evidence
- **Done when:** sandbox shows three independent services proving agreement on an order, and catching disagreement with signed evidence.

---

## 16. Production-ready definition of done

- [ ] No 2xx returned to a provider without committed storage (tested E10)
- [ ] At-least-once delivery proven under worker crash (E2) and target outage (E1)
- [ ] Duplicates collapse (E3); recovered + real webhook for same entity collapse (natural key)
- [ ] SSRF guard incl. DNS rebinding and metadata IPs (E11, unit table)
- [ ] All secrets encrypted at rest; tokens hashed; audit for every mutation
- [ ] Read-only toward host DB and PSP; fixes only via approved signed remediation
- [ ] Metrics, traces, health/readiness, alert rules, runbooks
- [ ] Graceful shutdown, migrations with lock, zero-downtime upgrade notes
- [x] Retention jobs; documented capacity numbers from real benchmark
- [ ] CI: typecheck, lint, unit, integration, e2e, CodeQL, Trivy all green; coverage ≥ 85 % on core
- [ ] Multi-arch image released; OCI Terraform validates

---

## 17. Honest claims (README + resume)

Say:
- "Self-hosted webhook gateway in TypeScript + PostgreSQL that detects and recovers webhooks the provider never delivered, and verifies multi-system order workflows with grace windows and evidence timelines."
- "At-least-once delivery using Postgres `FOR UPDATE SKIP LOCKED` job leases with fencing tokens; verified by 12 automated fault-injection scenarios (worker kill -9, target outage, provider webhook disablement, dual-write crash, 3PL drift)."
- "SSRF-hardened delivery (DNS pinning, private/metadata IP blocking), AES-256-GCM secret storage with OCI Vault key provider, RBAC + audit log."
- "Shipped with OpenTelemetry tracing, Prometheus metrics/Grafana dashboards, multi-arch GHCR images, and Terraform for OCI."
- Benchmarks: only measured numbers.

Don't say: "first ever", "exactly-once", "replaces Temporal/Svix", "zero data loss" without the scenario list that backs it.

Resume bullets (fill numbers after M8):
- Built Hookwarden, an open-source TypeScript/PostgreSQL webhook gateway with missing-event recovery and workflow reconciliation; verified zero silent event loss across 12 fault-injection scenarios in CI.
- Designed a Postgres-only job queue (SKIP LOCKED, leases, fencing tokens, circuit breakers, DLQ) sustaining __ req/s ingest at p99 __ ms on a 2-vCPU OCI Ampere VM.
- Deployed on OCI with Terraform (VCN, LB, managed PostgreSQL, Vault), multi-arch container releases, CodeQL/Trivy-gated CI.

---

## 18. Risks & open decisions

| Risk / decision | Plan |
|---|---|
| No Docker/Postgres on dev machine | embedded-postgres for dev/tests now; Docker Desktop recommended for sandbox demo. |
| Razorpay API details (endpoints, filters, limits) may differ from assumptions | Client isolated behind interface; mock-psp mirrors documented behavior; verify against Razorpay test mode before claiming live support. |
| PSP keys may not be scope-restricted | GET-only client, separate key, egress allowlist; documented honestly. |
| Recovered events lack provider signature | Hosts verify Hookwarden signature; `x-hookwarden-source: recovered` flag; opt-in `auto_recover`. |
| Postgres as queue at high volume | Partial indexes, batch claims, retention; documented limit + partitioning path (monthly `events` partitions) as future work. |
| Scope size | Strict milestone order; each milestone shippable. |
| Name collision "Hookwarden" | Check GitHub/npm before first public push. |
| License | Apache-2.0 (patent grant, permissive). Change before first push if desired. |
| Protocol adoption | Out of our control. Value stands without it (sandbox demo, resume); keep spec small and HTTP-native to lower adoption cost. |

---

## 19. Configuration reference (env)

| Var | Default | Notes |
|---|---|---|
| `HOOKWARDEN_ROLE` | `all` | `api`/`worker`/`scheduler`/`all` |
| `DATABASE_URL` | — | required |
| `DATABASE_POOL_MAX` | 20 | |
| `HOOKWARDEN_MASTER_KEY` / `_FILE` | — | required, 32 bytes base64 |
| `KEY_PROVIDER` | `local` | `local`/`oci-vault` |
| `PORT` / `METRICS_PORT` | 8080 / same | |
| `PUBLIC_BASE_URL` | — | for UI links |
| `SESSION_SECRET` | — | UI cookie signing |
| `WORKER_CONCURRENCY` | 32 | |
| `WORKER_POLL_MS` | 1000 | |
| `ALLOW_PRIVATE_REPLAY` | false | dev |
| `ALLOW_HTTP_DESTINATIONS` | false | dev |
| `ALLOW_UNSIGNED_ENDPOINTS` | false | dev |
| `REDACT_PATHS` | `card,email,contact,vpa` | |
| `RETENTION_EVENTS_DAYS` | 30 | |
| `RETENTION_EVIDENCE_DAYS` | 90 | |
| `REQUIRE_TWO_PERSON_APPROVAL` | true | |
| `ALERT_SLACK_WEBHOOK_URL`, `ALERT_WEBHOOK_URL`, `SMTP_URL`, `ALERT_EMAIL_TO` | — | |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | tracing off if unset |
| `LOG_LEVEL` | `info` | |

---

## 20. State Attestation Protocol (SAP) — vision & spec outline

### 20.1 Problem

When a payment provider, a merchant and a logistics partner each hold their own record of "order 123", nobody can cheaply prove the records agree. Webhooks announce *that something happened*; they don't let a party later *prove what the current state is*. Today the options are manual CSV reconciliation, heavy EDI, or blockchain. SAP is a small HTTP + signature standard in between.

### 20.2 Core idea

Each participating party exposes a read-only, signed endpoint:

```
GET /.well-known/state-attestation/v0/{entity_type}/{entity_id}
Accept: application/sap+json
Authorization: Bearer <partner token>          # access control is out of scope; any HTTP auth works
```

Response:

```json
{
  "sap": "0",
  "issuer": "https://3pl.example",
  "subject": { "type": "shipment_order", "id": "SO-889", "refs": { "merchant_order_id": "123" } },
  "state": "SHIPPED",
  "attributes": { "carrier": "bluedart", "awb": "BD123", "amount_minor": 54900, "currency": "INR" },
  "as_of": "2026-12-07T10:15:00Z",
  "issued_at": "2026-12-07T10:15:02Z",
  "expires_at": "2026-12-07T10:20:02Z",
  "nonce": "client-supplied-or-random",
  "kid": "2026-12-a",
  "sig": "base64url(Ed25519(signing_input))"
}
```

- `signing_input` = RFC 8785 (JCS) canonical JSON of the object **without** `sig`.
- Keys published at `GET /.well-known/state-attestation/keys` (JWKS-style, Ed25519 `OKP`), cached with HTTP caching; `kid` supports rotation.
- Optional `?nonce=` lets the verifier bind a response to its request (anti-replay); otherwise freshness via `issued_at`/`expires_at` (max 5 min skew).
- Errors: `404` with signed `{"state":"NOT_FOUND"}` attestation (a signed "I don't have it" is evidence too), `429` with `Retry-After`.

### 20.3 How Hookwarden uses it

- New probe source `attestation` in flows:
  ```yaml
  sources:
    tpl_attest: { type: attestation, issuer: "https://3pl.example", tokenEnv: TPL_SAP_TOKEN }
  steps:
    - key: shipped_agreed
      probe: { source: tpl_attest, entityType: shipment_order, entityId: "{{steps.supplier_order_placed.observed.supplier_order_id}}" }
      assert: { in: { path: "$.state", values: [SHIPPED, DELIVERED] } }
  ```
- Verified attestations stored in `attestations(id, issuer, kid, subject_type, subject_id, state, body jsonb, sig, verified_at)` and linked from `evidence` → evidence timelines contain **signed third-party proof**, usable in disputes.
- Cross-party invariant: compare two parties' attestations about the same subject (e.g. merchant says `PAID 54900`, PSP says `CAPTURED 54900`, 3PL says `SHIPPED`) → mismatch = violation with both signed documents attached.
- Hookwarden can also **issue** attestations about its own inbox (`webhook_event` received/delivered), so partners can verify "did you receive my webhook?" without support tickets.

### 20.4 Design principles

- HTTP-native, JSON, no blockchain, no shared database, no central registry.
- Read-only by design: attestations describe state; they never trigger actions.
- Minimal: one endpoint + one key endpoint. Adopting it should take a partner < 1 day.
- Verifiable offline later (signed documents can be archived and re-verified).

### 20.5 Honest status

v0 is an experimental spec authored with Hookwarden as reference implementation. Its impact depends on adoption by others, which is not guaranteed. The demo (three mock companies agreeing/disagreeing) proves the mechanism; real-world adoption is a separate, long-term effort.
