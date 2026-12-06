# Benchmarks

Measured with `npm run bench` (`scripts/bench.ts`). Run it yourself; numbers depend heavily on
disk and CPU.

## What is measured

- **Ingest:** signed Razorpay-style webhooks posted over real HTTP to `/in/:slug`. Each request
  verifies the HMAC, then commits the event and one delivery job in one Postgres transaction
  **before** answering 202. Latency is measured at the client, from send to response.
- **Delivery:** workers claim jobs (`FOR UPDATE SKIP LOCKED`, leased), sign with Standard Webhooks,
  POST to a local receiver that answers 200 at once, and commit the result plus an attempt row.

## Setup

- One laptop for everything: load generator, Hookwarden, Postgres and receiver share the CPU.
  Intel i5-10300H (4 cores / 8 threads), 16 GiB RAM, Windows 11, Node 24.18.
- Postgres 18 (embedded binaries), default settings, **fsync on** (durable commits).
- One Hookwarden process for ingest (no replicas), database pool of 40 connections.

## Results (2026-12-07)

| Run                                          | Ingest throughput | Ingest p50 / p95 / p99 | Delivery throughput | Lost / duplicated |
| -------------------------------------------- | ----------------- | ---------------------- | ------------------- | ----------------- |
| 5,000 webhooks, 50 senders, 1 worker × 32    | 693 req/s         | 61 / 83 / 333 ms       | 1,119 deliveries/s  | 0 / 0             |
| 20,000 webhooks, 100 senders, 2 workers × 32 | 864 req/s         | 110 / 142 / 178 ms     | 1,134 deliveries/s  | 0 / 0             |

Every request got 202, and every event was delivered exactly once to the receiver. Retries were not
needed: the receiver never failed.

## How to read this

- About 700–860 durable webhooks per second from one process is around 60–75 million a day. That is
  far above what one merchant's PSP sends. Each request waits for a durable commit, so Postgres commit latency dominates.
- p99 rises when the load generator and database fight over the same 4 cores. On a separate
  database host, expect a flatter tail.
- Delivery runs at about 1,100 per second and did not grow from 1 to 2 workers on this machine:
  most likely the claim and finish queries on the shared Postgres are the hot path. Real receivers are slower than an
  instant 200, so in production the receiver and `max_in_flight` set the limit.

## Scaling notes

- Ingest is stateless: add API replicas behind a load balancer. All of them write to the same
  Postgres, so commit throughput is the shared ceiling.
- Workers scale horizontally. Lease fencing keeps any number of replicas safe.
- At sustained high volume, keep `RETENTION_EVENTS_DAYS` small so `events` and `delivery_jobs` stay
  small. Partitioning `events` by month is the next step and is not built yet.
