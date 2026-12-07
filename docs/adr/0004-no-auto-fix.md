# ADR 0004: No automatic fixes

**Status:** accepted

## Context

When an invariant breaks ("paid order without supplier order"), the fix is often obvious, and
auto-remediation is tempting. But the same signal can mean different things: the supplier call may
have succeeded and only the save failed. A blind retry could double-order, double-refund or
double-ship.

## Decision

Hookwarden detects, explains and **proposes**. It never acts on its own:

- Flows declare the allowed actions per step. Operators can propose only those.
- A different admin approves (two-person rule, on by default, enforced on the server).
- The approved request is delivered to the **host app** as a signed webhook with an
  `idempotency-key`, through the same retried delivery engine. The host performs the fix
  idempotently.
- The violation closes as `remediated` only when the probe passes again. A request alone is not
  enough.
- Blind spots (the host reported `started` but no result) become `manual_check`, never a retry.

## Consequences

- Slower than auto-fix for the easy cases. In exchange, every change has a named proposer and
  approver in the audit log, and the host keeps control of its own writes.
- Hosts must implement a small remediation endpoint (example in `sandbox/mock-store`).
- Auto-approval rules for low-risk actions could come later, as an explicit opt-in per action.
