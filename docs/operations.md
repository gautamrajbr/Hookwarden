# Operations

## Deploy

- **Single host:** [docker-compose.yml](../docker-compose.yml) runs Postgres, a one-shot `migrate`,
  then the API, two workers and a scheduler from one image. Put TLS in front.
- **OCI:** [deploy-oci.md](deploy-oci.md) (Terraform: load balancer with TLS, Ampere VM, managed or
  self-hosted Postgres, Vault).
- **Anything else:** run the image with `HOOKWARDEN_ROLE` set per deployment. Run
  `dist/cli/index.js migrate` as a job before each rollout.

The image runs as non-root on distroless and needs no writable filesystem.

## First steps after install

```sh
hookwarden migrate
hookwarden user create --username alice --role admin       # UI login; prints a generated password once
hookwarden token create --name ci --role operator           # API/CLI access; printed once
RZP_SECRET=... hookwarden endpoint create --slug razorpay-live --provider razorpay --secret-env RZP_SECRET
hookwarden destination add --endpoint razorpay-live --url https://app.example.com/webhooks
RZP_KEY_SECRET=... hookwarden psp add --name rzp-live --endpoint razorpay-live \
  --key-id rzp_live_... --key-secret-env RZP_KEY_SECRET     # use a read-only key
hookwarden flow upload flows/order_fulfillment.yaml --activate
SLACK_URL=... hookwarden alerts channel add --name ops --kind slack --url-env SLACK_URL --min-severity warning
```

Roles (for users and tokens): `viewer` (read), `operator` (replay, retry, acknowledge, propose fixes), `admin` (config,
tokens, flows, approve fixes), `reporter` (checkpoints only). Every change is written to
`audit_log`.

## Configuration

All configuration comes from environment variables. Invalid values stop the process at startup
with a list of every problem.

| Variable                                                                                                 | Default                      | Notes                                                                                                     |
| -------------------------------------------------------------------------------------------------------- | ---------------------------- | --------------------------------------------------------------------------------------------------------- |
| `HOOKWARDEN_ROLE`                                                                                        | `all`                        | `api`, `worker`, `scheduler`, `all`                                                                       |
| `DATABASE_URL`                                                                                           | —                            | required                                                                                                  |
| `DATABASE_POOL_MAX` / `DATABASE_CONNECT_TIMEOUT_MS`                                                      | 20 / 2000                    | per process                                                                                               |
| `HOST` / `PORT`                                                                                          | `0.0.0.0` / 8080             |                                                                                                           |
| `TRUST_PROXY_HOPS`                                                                                       | 0                            | set to the number of proxies in front (1 behind one load balancer), so rate limits use the real client IP |
| `LOG_LEVEL`                                                                                              | `info`                       | JSON logs (pino), secrets redacted                                                                        |
| `KEY_PROVIDER`                                                                                           | `local`                      | `local` or `oci-vault`                                                                                    |
| `HOOKWARDEN_MASTER_KEY`                                                                                  | —                            | 32 bytes base64 (`hookwarden keys generate`); required with `local`                                       |
| `HOOKWARDEN_MASTER_KEY_PREVIOUS`                                                                         | —                            | comma list, still accepted for decryption during rotation                                                 |
| `OCI_KMS_CRYPTO_ENDPOINT`, `OCI_KMS_KEY_ID`, `HOOKWARDEN_WRAPPED_KEY`, `HOOKWARDEN_WRAPPED_KEY_PREVIOUS` | —                            | `oci-vault`: Vault endpoint, key OCID, wrapped data keys                                                  |
| `OCI_AUTH` / `OCI_CONFIG_FILE` / `OCI_CONFIG_PROFILE`                                                    | `instance_principal`         | or `resource_principal`, `config_file`                                                                    |
| `SESSION_SECRET`                                                                                         | random                       | ≥ 32 chars; set it, or UI sessions reset on restart and don't work across replicas                        |
| `INSECURE_COOKIES`                                                                                       | false                        | only for plain-HTTP local use                                                                             |
| `INGEST_RATE_LIMIT_PER_MIN`                                                                              | 3000                         | per client IP                                                                                             |
| `WORKER_CONCURRENCY` / `WORKER_POLL_MS`                                                                  | 32 / 1000                    |                                                                                                           |
| `CIRCUIT_FAILURE_THRESHOLD`                                                                              | 10                           | consecutive failures before a destination's circuit opens                                                 |
| `SHUTDOWN_GRACE_MS`                                                                                      | 30000                        | in-flight work finishes or its lease expires                                                              |
| `REDACT_KEYS`                                                                                            | card, email, contact, vpa, … | JSON keys masked in UI/API views and evidence                                                             |
| `REQUIRE_TWO_PERSON_APPROVAL`                                                                            | true                         | remediation approver ≠ proposer                                                                           |
| `ALERT_REPEAT_HOURS`                                                                                     | 6                            | reminder interval for open alerts                                                                         |
| `PUBLIC_URL`                                                                                             | —                            | links in alerts                                                                                           |
| `RETENTION_EVENTS_DAYS`                                                                                  | 30                           | min 8 (above the 7-day gap lookback)                                                                      |
| `RETENTION_EVIDENCE_DAYS`                                                                                | 90                           | finished instances, checkpoints, resolved alerts                                                          |
| `METRICS_PORT` / `METRICS_HOST`                                                                          | 9464 / `0.0.0.0`             | separate listener; 0 disables                                                                             |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME`                                                      | — / `hookwarden`             | tracing is off unless set                                                                                 |
| `ALLOW_HTTP_DESTINATIONS`, `ALLOW_PRIVATE_REPLAY`, `ALLOW_PRIVATE_PROBES`, `ALLOW_UNSIGNED_ENDPOINTS`    | false                        | **development only**                                                                                      |

## Upgrades

1. Read the CHANGELOG.
2. Run the new image's `migrate` (advisory-locked; safe if two run at once).
3. Roll out API, workers and scheduler in any order. Migrations are written to stay compatible with
   the previous release (expand first, contract one release later), so old and new processes can
   overlap during a rolling deploy. Shutdown is graceful: workers stop claiming, finish or abandon (lease expires), then
   exit.

## Backup and restore

All state is in Postgres: events, queue, flows, evidence, encrypted secrets.

- **Managed Postgres:** turn on automated backups with point-in-time recovery.
- **Self-hosted:** `pg_dump -Fc` nightly plus WAL archiving if you need PITR. Test restores.
- Back up the **master key separately** (or rely on OCI Vault). A database backup without it
  cannot decrypt endpoint, destination or PSP secrets.
- After a restore, events received after the backup point are lost from the inbox. Run a gap sweep
  (`hookwarden psp sweep`): it rebuilds missing PSP events from the provider's API.

## Key rotation

```sh
hookwarden keys generate          # new key (local) or new wrapped data key (oci-vault)
# set it as HOOKWARDEN_MASTER_KEY (or HOOKWARDEN_WRAPPED_KEY); move the old one to *_PREVIOUS; restart
hookwarden keys rotate            # re-encrypts every stored secret under the new key (idempotent)
# run it again: once it re-encrypts 0 rows, remove the old key from *_PREVIOUS
```

Endpoint signing secrets rotate per endpoint (`hookwarden endpoint rotate-secret`). The previous
secret stays valid until the next rotation, so you can update the provider without downtime.

## Retention

The scheduler purges hourly in batches of 1,000 rows (each batch its own short transaction):

- events older than `RETENTION_EVENTS_DAYS` whose deliveries all succeeded or were cancelled (their
  jobs and attempt logs go with them). DLQ and undelivered events are kept until handled.
- finished flow instances (with evidence, violations, step states), checkpoints and resolved alerts
  older than `RETENTION_EVIDENCE_DAYS`. Active instances are never purged.
- rejected requests after 7 days.

The audit log is never purged by Hookwarden.

## Scaling

- **API:** stateless; add replicas. Commit latency of the primary is the shared ceiling
  ([benchmarks](benchmarks.md)).
- **Workers:** add replicas or raise `WORKER_CONCURRENCY`. Per-destination `max_in_flight` and the
  circuit breaker keep one slow receiver from starving the others.
- **Scheduler:** two replicas give failover; tasks and instance checks are leased, so work is not
  duplicated.
- **Database pool:** roughly replicas × `DATABASE_POOL_MAX` must fit `max_connections`. Workers use
  `LISTEN` for instant wake-ups, which needs a session-mode connection. Behind a transaction-mode
  pooler, connect workers to Postgres directly. They still poll every `WORKER_POLL_MS` either way.

## Observability

- Metrics: `/metrics` on `METRICS_PORT`. Grafana dashboard:
  `deploy/observability/grafana/hookwarden-dashboard.json`. Alert rules:
  `deploy/observability/prometheus/alerts.yml`. Each rule has a runbook in
  [runbooks.md](runbooks.md).
- Traces: set `OTEL_EXPORTER_OTLP_ENDPOINT`. One trace runs from ingest through the durable queue
  to delivery, and destinations receive `traceparent`.
- `npm run sandbox` or `docker compose -f docker-compose.sandbox.yml up` runs the whole stack with
  Prometheus, Grafana and Jaeger.
