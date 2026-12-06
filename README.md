# Hookwarden

**Production invariants as code.**

Declare the business rules your systems must always satisfy, for example _"every paid order has a supplier order within 15 minutes, and the money matches"_. Hookwarden checks them continuously across your database, payment provider and partner APIs. It uses grace windows so normal async lag doesn't raise false alarms, keeps an evidence timeline for every verdict, and only fixes things through human-approved, signed remediation requests.

It ships with:

- **A reliable webhook inbox.** HMAC verification on raw bytes, commit-before-acknowledge, deduplication, Postgres `SKIP LOCKED` delivery with leases, retries, circuit breaking, a DLQ and replay.
- **Missing-webhook recovery.** It polls the provider's read APIs to find events that never arrived (for example after a provider disables your webhook) and re-injects them.
- **The State Attestation Protocol (experimental).** Signed, read-only state endpoints let separate companies prove they agree on shared state.

TypeScript, Node.js 24, PostgreSQL only. No Redis, no Kafka.

> Status: early development (milestone M0). See [implementation_plan.md](implementation_plan.md) for the full design and roadmap.

## Quick start (development)

```bash
npm install
npm run db:dev          # embedded Postgres on :5433 (no Docker needed), keep running
cp .env.example .env    # then set HOOKWARDEN_MASTER_KEY
npm run migrate
npm run dev             # http://localhost:8080/healthz
npm test                # unit + integration (starts its own throwaway Postgres)
```

Set `TEST_DATABASE_URL` to run integration tests against an existing Postgres server instead.

## License

Apache-2.0
