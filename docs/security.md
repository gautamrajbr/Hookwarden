# Security model

Hookwarden receives untrusted traffic from the internet, holds secrets for providers and partners,
makes outbound requests to URLs that operators configure, and reads production databases. This
page lists what we protect, against whom, and how. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## Assets

| Asset                                                            | Where                                                                              |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Provider signing secrets, outbound signing secrets, PSP API keys | `endpoints`, `destinations`, `psp_connections` (encrypted)                         |
| Master key                                                       | env / file (`local`) or OCI Vault (`oci-vault`, only the wrapped form on the host) |
| Webhook payloads (may contain PII)                               | `events.body` (plaintext; access via RBAC, views redacted)                         |
| Read access to host DB, PSP and partner APIs                     | env vars named in flows, encrypted PSP connections                                 |
| Operator accounts, tokens and sessions                           | `users` (scrypt hashes only), `api_tokens` (SHA-256 hashes only), signed cookies   |

## Trust boundaries and threats

### 1. Internet → ingest (`/in/:slug`)

| Threat                       | Control                                                                                                                                                                                       |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Forged webhooks              | HMAC verification on raw bytes per provider, constant-time compare. Unsigned endpoints need an explicit dev flag. Timestamped schemes (Stripe, Standard Webhooks) enforce a tolerance window. |
| Replay of a captured webhook | Dedupe key (natural key or provider id) makes a replay a no-op `200`.                                                                                                                         |
| Flooding / large bodies      | Per-IP rate limit (`TRUST_PROXY_HOPS` for the real client IP), per-endpoint body limit (declared and streamed).                                                                               |
| Acknowledged-but-lost events | Commit before 2xx. Any persistence failure is `503`, so the provider retries.                                                                                                                 |
| Slug enumeration             | Unknown slug `404`, disabled `410`. No secrets or internals in error bodies. Failures are logged to `rejected_requests` with a body prefix only.                                              |

### 2. Hookwarden → outbound (destinations, probes, alerts, remediation targets)

| Threat                             | Control                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| SSRF to metadata/internal services | URLs are checked at config time and **again at connect time**. DNS is resolved once, checked against private, loopback, link-local (`169.254.169.254`), CGNAT and IPv6 ULA ranges, then the socket is **pinned** to that IP (no DNS rebinding). No redirects followed. HTTPS required unless a dev flag is set. Private targets need an explicit per-destination opt-in. |
| Slow or hostile receivers          | Hard timeouts, response read capped at 4 KiB, per-destination concurrency limit and circuit breaker.                                                                                                                                                                                                                                                                     |
| Receivers trusting forged traffic  | Every request is signed (Standard Webhooks) with a per-destination secret. `webhook-id` is stable for dedupe, and the timestamp limits replay.                                                                                                                                                                                                                           |

### 3. Hookwarden → observed systems

| Threat                          | Control                                                                                                                                                                                       |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Corrupting host data            | Read-only by design ([ADR 0002](adr/0002-read-only-reconciler.md)): `READ ONLY` transactions plus `statement_timeout`, GET-only HTTP, read-only PSP keys. Docs require least-privilege users. |
| SQL injection through templates | SQL text cannot contain templates (rejected at upload). Values are bind parameters only.                                                                                                      |
| Hostile flow files              | Admin-only upload; zod-validated; size, alias and step limits; no custom YAML tags. Secrets referenced by env name, never inline.                                                             |
| Dangerous automatic fixes       | None ([ADR 0004](adr/0004-no-auto-fix.md)): declared actions only, two-person approval, executed by the host idempotently.                                                                    |

### 4. Operators → API and UI

| Threat                               | Control                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Stolen tokens                        | Tokens are shown once and stored as SHA-256. Optional expiry; revocable. Least-privilege roles (`viewer`, `operator`, `admin`, `reporter`).                                                                                                                                                                                                                                                                                                                                                                |
| Password guessing / stolen passwords | Passwords are hashed with scrypt (N=2^15, r=8, p=1, 16-byte random salt) and never stored or logged. Minimum 12 characters. Five wrong passwords lock the account for 15 minutes, and login is rate-limited per IP (20/min). Unknown usernames take the same time and get the same error as wrong passwords, so accounts can't be enumerated. Changing a password, role or disabling an account bumps a session version, which signs out every existing session. Failed logins are written to `audit_log`. |
| Session theft / CSRF / XSS           | `HttpOnly; Secure; SameSite=Strict` signed session cookie (8 h), CSRF token on every form, strict CSP (`default-src 'none'`), `X-Frame-Options: DENY`, server-rendered HTML with escaping.                                                                                                                                                                                                                                                                                                                 |
| Insider misuse                       | Every mutation goes to `audit_log` (actor, action, target). Two-person rule on remediations. Private-network replays are admin-only and need a flag.                                                                                                                                                                                                                                                                                                                                                       |
| PII exposure in views                | Configurable key redaction (`REDACT_KEYS`) in API, UI and stored evidence.                                                                                                                                                                                                                                                                                                                                                                                                                                 |

### 5. Secrets at rest

- AES-256-GCM with a random 96-bit nonce per value. AAD binds each ciphertext to `table:id:column`,
  so a ciphertext copied into another row fails to decrypt.
- Key ids allow rotation: old keys stay readable from `*_PREVIOUS`, and `hookwarden keys rotate`
  re-encrypts everything under the current key.
- `oci-vault`: envelope encryption. The host only has a wrapped data key; the instance unwraps it
  at boot with its own identity, and IAM allows only `KEY_DECRYPT` on that one key.
- Logs redact authorization headers, signatures and secret fields.

## Supply chain and build

- Lockfile committed (`npm ci` installs exactly what was reviewed), Dependabot (npm, actions, docker,
  terraform). CodeQL (`security-extended`) and a Trivy image scan that fails CI on fixable
  HIGH/CRITICAL findings.
- Image: distroless, non-root, read-only filesystem compatible. Dependencies are installed with
  `--ignore-scripts`. Release images ship with an SBOM and build provenance.

## Known limits

- Webhook bodies are stored in plaintext so they can be searched and replayed. Protect the
  database, and use redaction for views.
- Terraform state and instance metadata contain the database password and session secret.
  Use a private, encrypted state backend.
- A compromised admin token can change destinations (where data goes). Keep admin tokens few,
  short-lived, and watch the audit log.
- No built-in SSO. Put the UI behind your identity-aware proxy if you need it.
