# Contributing

Thanks for helping. Bug reports, docs fixes and focused pull requests are all welcome.

## Setup

Requirements: Node.js 24+. Docker is optional; tests and the sandbox run on an embedded Postgres.

```sh
npm install
npm test            # unit + integration (starts its own throwaway Postgres)
npm run test:e2e    # E1–E12 fault-injection scenarios on the full sandbox world
npm run demo        # guided tour, ~1 minute
npm run sandbox     # everything running in real time, with chaos commands
```

Set `TEST_DATABASE_URL` (an admin connection) to use an existing Postgres server instead of the
embedded one.

## Before you open a pull request

```sh
npm run typecheck && npm run lint && npm run test:all
```

- **Tests prove behaviour.** Delivery, locking and leases are tested against real Postgres, never
  mocks. A bug fix starts with a failing test.
- **Keep the guarantees.** Changes must not weaken commit-before-acknowledge, lease fencing, SSRF
  checks, read-only probes or the two-person rule ([docs/security.md](docs/security.md)). If a
  change touches them, say so in the PR.
- **Migrations are forward-only** (`migrations/NNNN_name.sql`) and must stay compatible with the
  previous release (add first, remove one release later). Never edit an applied migration: the
  runner checks checksums.
- **Style:** TypeScript strict and Node type stripping (no enums, namespaces or parameter
  properties). ESLint `strictTypeChecked` and Prettier are enforced in CI.
- Larger design changes: open an issue first. Significant decisions get an ADR in `docs/adr/`.
- Update `CHANGELOG.md` under "Unreleased".

## Commit messages

Short imperative subject (`delivery: honour Retry-After on 503`), then a body explaining why.

## License

By contributing you agree that your contributions are licensed under the Apache-2.0 license.
