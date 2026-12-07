# ADR 0001: Postgres is the only datastore and queue

**Status:** accepted

## Context

Hookwarden needs a durable inbox, a delivery queue with retries and leases, scheduled tasks, an
audit log and the invariant engine's state. A typical design adds Redis or Kafka for the queue.

## Decision

Use PostgreSQL for everything, and nothing else:

- The queue is a table: claims use `FOR UPDATE SKIP LOCKED` and partial indexes on due jobs.
- Ownership uses leases plus a fencing token (`lease_id`). Writes check the token, so a stalled
  worker cannot overwrite a newer worker's result.
- Wake-ups use `LISTEN/NOTIFY`; polling is only the fallback.
- Scheduled tasks are rows claimed the same way (each task runs on one replica at a time).

## Consequences

- **Atomicity for free:** "store the event and enqueue its deliveries" is one transaction. There is
  no dual write between a database and a broker, which is exactly the bug class Hookwarden exists
  to catch in other systems.
- **One thing to operate, back up and secure.** Restoring a backup restores queue and data together,
  consistently.
- **Ceiling:** commit throughput of one primary. Measured on a laptop: about 700–860 durable
  ingests/s and about 1,100 deliveries/s ([benchmarks](../benchmarks.md)). That is orders of
  magnitude above one merchant's webhook volume. Retention keeps hot tables small. Monthly
  partitioning of `events` is the documented next step, not built.
- Not a fit for millions of events per second or fan-out to thousands of consumers. That is a
  different product.
