# ADR 0003: Dedupe on natural keys

**Status:** accepted

## Context

The same business event can reach Hookwarden in several ways: the original webhook, provider
retries (sometimes with a new event id), a manual resend from the provider dashboard, and a
**recovered** event the gap detector rebuilds from the API. Provider event ids alone don't
recognize these as the same event. A recovered event has no provider event id at all.

## Decision

For payment providers, the dedupe key is the **natural key** `<event type>:<entity id>`, for
example `payment.captured:pay_123` or `refund.processed:rfnd_9`. Ingest inserts with
`on conflict (endpoint_id, dedupe_key) do nothing`, so whichever copy arrives first wins and every
later copy answers `200` (duplicate). Other providers default to the provider's event id
(configurable per endpoint: `provider`, `natural_key`, `payload_hash`).

Downstream, each delivered event has a stable `webhook-id`, so receivers can dedupe again with one
unique index.

## Consequences

- A real webhook that arrives after its recovered twin is never delivered twice.
- Concurrent duplicates race safely: the unique index decides, not application code.
- An entity that genuinely emits the same event type twice (rare; e.g. two partial refunds are
  different refund entities, so they are not affected) would collapse. Retention bounds how long a
  key blocks re-delivery (`RETENTION_EVENTS_DAYS`, minimum 8 days, above the 7-day gap lookback).
