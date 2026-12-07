# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability
reporting: the repository's **Security** tab → **Report a vulnerability**.

Include what you found, how to reproduce it, the impact you expect, and the version or commit. You
should get a first reply within 7 days. Fixes for confirmed issues are released as soon as
practical and credited in the CHANGELOG, unless you prefer to stay anonymous.

## Supported versions

Hookwarden is pre-1.0. Only the latest release receives security fixes.

## Scope

In scope: anything that breaks the guarantees in [docs/security.md](docs/security.md), for example
accepting unsigned or forged webhooks, acknowledging without storing, SSRF from deliveries or
probes, secret disclosure, privilege escalation between roles, writes to observed systems, or
bypass of the two-person rule.

Out of scope: findings that need the `ALLOW_*` development flags, a compromised admin token or
host, or the mock services in `sandbox/`.
