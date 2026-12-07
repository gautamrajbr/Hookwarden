# ADR 0002: The reconciler is read-only

**Status:** accepted

## Context

To check invariants, Hookwarden reads the host's database, the PSP's API and partner APIs. It would
be easy to let probes also "fix" things, or to reuse write-capable credentials.

## Decision

Hookwarden never writes to systems it observes:

- Postgres probes run inside `BEGIN READ ONLY` with `statement_timeout`. Docs require a SELECT-only
  database user. SQL text cannot contain templates; values are bind parameters.
- HTTP probes are GET only, rate-budgeted, SSRF-checked (DNS pinned, private and metadata ranges
  blocked).
- PSP access uses read-only API keys. The gap detector's mock PSP counts non-GET requests, and the
  tests assert that the count is zero.
- Missing data is filled only **inside Hookwarden** (recovered events in its own inbox, delivered
  like any webhook). Changes to the host go through remediation requests that the host executes
  ([ADR 0004](0004-no-auto-fix.md)).

## Consequences

- A compromised or buggy Hookwarden can leak what it can read, but cannot corrupt the systems it
  watches. Read-only credentials also make security review simpler.
- Some fixes take one more hop (a remediation webhook) instead of a direct write.
- Probe errors make an invariant **unknown**, never "failed": no violations from outages of the
  observer.
