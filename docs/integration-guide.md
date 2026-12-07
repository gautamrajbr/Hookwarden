# Integration guide

How to put Hookwarden in front of your app, verify what it sends you, report progress, and take
remediation requests.

```
Provider ──► POST /in/<slug> ──► Hookwarden (verify, store, ack) ──► POST <your URL> (signed, retried)
```

## 1. Receive provider webhooks through Hookwarden

```sh
# One inbound endpoint per provider account. The signing secret comes from an env var, never argv.
RZP_WEBHOOK_SECRET=... hookwarden endpoint create --slug razorpay-live --provider razorpay \
  --secret-env RZP_WEBHOOK_SECRET

# Where Hookwarden delivers. Prints the outbound signing secret once; store it in your app.
hookwarden destination add --endpoint razorpay-live --url https://app.example.com/webhooks/razorpay
```

Set the provider's webhook URL to `https://<hookwarden-host>/in/razorpay-live`. Supported
providers: `razorpay`, `stripe`, `github`, `standard_webhooks`, `generic_hmac` (configurable header
and encoding), and `none` (development only, needs `ALLOW_UNSIGNED_ENDPOINTS=true`).

Hookwarden answers the provider only **after** the event is committed to Postgres (`202` new,
`200` duplicate, `401` bad signature, `503` if the database is down, so the provider retries).

## 2. What your app receives

The **exact bytes** the provider sent, with these headers:

| Header                                             | Meaning                                                                                          |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `webhook-id`                                       | Hookwarden event id. Stable across retries and replays: **dedupe on it**.                        |
| `webhook-timestamp`                                | Unix seconds when this attempt was signed.                                                       |
| `webhook-signature`                                | `v1,<base64 HMAC-SHA256>` ([Standard Webhooks](https://www.standardwebhooks.com/)).              |
| `x-hookwarden-source`                              | `webhook` (normal), `recovered` (rebuilt by the gap detector), `replay`, `remediation`, `alert`. |
| `x-hookwarden-event-type`                          | e.g. `payment.captured`.                                                                         |
| `x-hookwarden-delivery-id`, `x-hookwarden-attempt` | Delivery job id and attempt number (for your logs).                                              |
| `traceparent`                                      | W3C trace context, when tracing is on.                                                           |
| forwarded headers                                  | Provider headers you listed on the destination (`forwardHeaders`), e.g. the original signature.  |

Answer **2xx quickly** (do the work in a background job, or make it fast and idempotent).
Delivery is **at least once**:

- `5xx`, timeouts and network errors are retried with exponential backoff and jitter (default 12
  attempts, capped at 1 h between them). After that the job goes to the DLQ for an operator to
  replay.
- `429` honours `Retry-After`.
- `4xx` other than 408/429 is treated as permanent and goes straight to the DLQ (configurable per
  destination).
- Repeated failures open a per-destination circuit breaker. Jobs then wait without using up
  attempts.

### Verify the signature

Always verify against the **raw body bytes**. The snippets below are shortened. The full versions in
[examples/verify](../examples/verify) are tested in CI against Hookwarden's own signer, using the
shared vector in `vector.json`. Any Standard Webhooks library works too.

**Node.js** ([verify.mjs](../examples/verify/verify.mjs))

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyHookwarden(headers, rawBody, secret, nowSec = Date.now() / 1000) {
  const id = headers['webhook-id'];
  const ts = headers['webhook-timestamp'];
  const sigs = headers['webhook-signature'];
  if (!id || !ts || !sigs || !/^\d+$/.test(ts)) return false;
  if (Math.abs(nowSec - Number(ts)) > 300) return false; // replay protection
  const key = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice(6), 'base64')
    : Buffer.from(secret, 'utf8');
  const expected = createHmac('sha256', key).update(`${id}.${ts}.`).update(rawBody).digest();
  return sigs.split(' ').some((p) => {
    if (!p.startsWith('v1,')) return false;
    const got = Buffer.from(p.slice(3), 'base64');
    return got.length === expected.length && timingSafeEqual(got, expected);
  });
}

// Express: app.post('/webhooks/razorpay', express.raw({ type: '*/*' }), (req, res) => { ... })
```

**Python** ([verify.py](../examples/verify/verify.py))

```python
import base64, hashlib, hmac, time

def verify_hookwarden(headers, raw_body: bytes, secret: str, now=None) -> bool:
    msg_id, ts, sigs = (headers.get(h) for h in ("webhook-id", "webhook-timestamp", "webhook-signature"))
    if not (msg_id and ts and sigs) or not ts.isdigit():
        return False
    if abs((time.time() if now is None else now) - int(ts)) > 300:
        return False  # replay protection
    key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode()
    expected = hmac.new(key, f"{msg_id}.{ts}.".encode() + raw_body, hashlib.sha256).digest()
    return any(
        p.startswith("v1,") and hmac.compare_digest(base64.b64decode(p[3:]), expected)
        for p in sigs.split(" ")
    )

# Flask: verify_hookwarden(request.headers, request.get_data(), SECRET)
```

**Go** ([go/verify.go](../examples/verify/go/verify.go))

```go
func Hookwarden(h http.Header, rawBody []byte, secret string, now time.Time, tolerance time.Duration) bool {
	id, ts, sigs := h.Get("webhook-id"), h.Get("webhook-timestamp"), h.Get("webhook-signature")
	if id == "" || ts == "" || sigs == "" {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || math.Abs(float64(now.Unix()-sec)) > tolerance.Seconds() {
		return false // malformed or outside the replay window
	}
	key := []byte(secret)
	if strings.HasPrefix(secret, "whsec_") {
		if key, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_")); err != nil {
			return false
		}
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	for _, part := range strings.Split(sigs, " ") {
		got, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(part, "v1,"))
		if strings.HasPrefix(part, "v1,") && err == nil && hmac.Equal(got, expected) {
			return true
		}
	}
	return false
}
```

### Deduplicate

Keep a table of processed `webhook-id`s, and insert into it in the same transaction as your side
effect:

```sql
insert into processed_webhooks (webhook_id) values ($1) on conflict do nothing;
-- 0 rows inserted → already handled: answer 200 and stop
```

Recovered events (gap detector) and real webhooks share a **natural key** inside Hookwarden
(e.g. `payment.captured:pay_123`). A late real webhook after a recovery is therefore a duplicate at
ingest and is never delivered twice.

## 3. Report progress (checkpoints)

For steps that Hookwarden cannot observe directly, or where a crash would leave it unclear what
happened ("did the supplier get the order?"), your app reports progress with a `reporter` token:

```sh
hookwarden token create --name shop-reporter --role reporter
```

```http
POST /api/v1/checkpoints
Authorization: Bearer <reporter token>
Content-Type: application/json

{ "flow": "order_fulfillment", "anchorKey": "ord_123", "step": "supplier_order_placed",
  "status": "started" }
```

Report `started` **before** the external call and `succeeded` (with `externalRef`) or `failed`
after it. If a step's grace window passes with `started` and no result, the flow's `blindSpot` turns
it into `manual_check`, not a blind retry that could place the order twice. Reporting is best
effort: never let it fail your checkout.

## 4. Take remediation requests

A flow can declare fixes (`remediations:` on a step) and a `remediationTarget`. When an operator
proposes one and a **different** admin approves it, Hookwarden POSTs to your target through the
same signed, retried delivery engine:

```json
{
  "remediationId": "01a2…",
  "action": "retry_supplier_order",
  "description": "Ask the shop to re-submit the supplier order (idempotent by order id)",
  "flow": "order_fulfillment",
  "anchorKey": "ord_123",
  "step": "supplier_order_placed",
  "violation": {
    "id": "…",
    "kind": "violated",
    "severity": "critical",
    "detail": "…",
    "openedAt": "…"
  },
  "anchor": { "key": "ord_123", "razorpay_order_id": "order_…" },
  "proposedBy": "alice",
  "approvedBy": "bob"
}
```

- Verify it like any delivery, using the secret in the env var named by
  `remediationTarget.secretEnv`.
- Make the action **idempotent**. The `idempotency-key` header (= `remediationId`) is stable across
  retries.
- Answer 2xx once the fix is done or safely queued. Hookwarden never changes your systems itself:
  it re-checks the invariant, and the violation closes as `remediated` when the probe passes.

A complete working receiver (webhooks, checkpoints, remediation) is in
[sandbox/mock-store/server.ts](../sandbox/mock-store/server.ts).
