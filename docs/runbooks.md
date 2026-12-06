# Runbooks

One section per alert in `deploy/observability/prometheus/alerts.yml`. Each says what it means,
what to check first, and how to fix it. Commands assume the `hookwarden` CLI can reach the database.

## HookwardenDown

**Meaning:** Prometheus cannot scrape an instance.
**Check:** `GET /healthz` (process) and `GET /readyz` (database, migrations, worker/scheduler loops).
**Fix:** If `/readyz` reports `migrations: false`, run `hookwarden migrate`. If `database: false`,
check Postgres connectivity and `DATABASE_URL`. Ingest is safe to restart at any time: nothing is
acknowledged before it is committed.

## HookwardenIngestErrors

**Meaning:** inbound webhooks get 5xx. Providers retry, but repeated failures make some of them
(Razorpay, after about a day) **disable the webhook**.
**Check:** logs for `ingest persist failed`; Postgres health (disk, connections, locks).
**Fix:** restore the database. Once 2xx resumes, run a gap sweep (`hookwarden psp sweep`) to
recover anything the provider gave up on.

## HookwardenDeliveryBacklog

**Meaning:** a due delivery has waited more than 5 minutes.
**Check:** `/readyz` on worker replicas (`delivery_worker`), `hookwarden_jobs{state="in_progress"}`,
open circuits.
**Fix:** start or scale workers (`HOOKWARDEN_ROLE=worker`). If one destination is slow, its
`max_in_flight` and circuit breaker keep it from blocking the others; check that destination.

## HookwardenDLQGrowing

**Meaning:** deliveries exhausted retries or got a non-retryable 4xx.
**Check:** UI → DLQ: last error and response snippet per job.
**Fix:** fix the receiver, then `hookwarden dlq retry --all` (or per job). Replays keep the original
`webhook-id`, so receivers that dedupe on it stay idempotent.

## HookwardenCircuitOpen

**Meaning:** a destination kept failing; deliveries to it are paused (attempts are not spent) and a
single probe request tests it after the cooldown.
**Check:** UI → Endpoints → destination status; attempt log for the error.
**Fix:** fix the receiver. The circuit closes on the first successful probe; queued jobs then drain.

## HookwardenWebhooksLikelyDisabled

**Meaning:** the PSP has payments in the recent window but almost none arrived as webhooks.
**Check:** the webhook settings in the provider dashboard (disabled, wrong URL, rotated secret).
**Fix:** re-enable the webhook / fix the URL or secret. Missing events are listed under Gaps;
recover them (or enable auto-recover for the connection) so the host app gets them.

## HookwardenCriticalViolation

**Meaning:** a critical step of a flow did not become true within its grace window.
**Check:** UI → Violations → instance: evidence timeline shows what each probe observed and when.
**Fix:** fix the cause in the host system, or propose a remediation declared by the flow (an admin
other than the proposer approves it). The violation closes by itself once the probe passes
(`auto_resolved` / `remediated`), or acknowledge it if it was handled out of band.

## HookwardenProbeErrors

**Meaning:** probes cannot reach a source (database, PSP, partner API). Those invariants are
**unknown**, not passing; no violation is raised from errors alone.
**Check:** evidence rows with outcome `error` show the message; env vars named in the flow
(`dsnEnv`, header `env:` values) must be set on scheduler replicas.
**Fix:** restore access or credentials. Checks resume automatically.

## HookwardenLeaseTakeovers

**Meaning:** workers or checkers lost leases mid-task (results discarded, work redone elsewhere).
Correct but wasteful.
**Check:** CPU throttling, event-loop stalls, very slow destinations or probes, clock problems.
**Fix:** give processes more CPU, lower `WORKER_CONCURRENCY`, or tighten destination timeouts.
