# PEVV ID: hand-over

Written 2026-12-12. Design: [IDENTITY.md](IDENTITY.md) (its Status section says what is tested and what is not). DevPlat adoption:
[INTEGRATION.md](INTEGRATION.md#10-pevv-id-sign-in-and-machine-identity).

## State

In the working tree of `integration/headless-core`, **not committed, not pushed**. Nothing outside this repository was changed.

## Run it

```bash
npm ci
npm run build:id                     # dist-id/: server, TypeScript client, account pages
node dist-id/pevv-id.mjs init --data <dir> --issuer http://localhost:8470
node dist-id/pevv-id.mjs invite --data <dir> --admin      # open the printed link after the next line
node dist-id/pevv-id.mjs serve --data <dir> --listen localhost:8470
```

`<dir>` holds `keys.json` and the database. Keep it outside the repository; back `keys.json` up separately.

## Check it

```bash
(cd clients/rust/pevv-id && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)   # first: builds the helper
npm run lint && npm run typecheck && npm test                                                              # Node 24.7+
```

## Next, in order

1. Commit (the owner decides), then let CI run it on Linux for the first time.
2. An independent security review of `src/pevv/id/server/` and `clients/rust/pevv-id/`.
3. Try a real YubiKey and authenticator app, and real SMTP, against a server on a test domain with a certificate.
4. DevPlat stage 1 (INTEGRATION.md 10.1): TLS provider first.

## Decisions for the owner

- Is PEVV ID's page, under the product's name, acceptable as DevPlat's login, or must the form live inside DevPlat (a design change)?
- Registration stays `invite` unless changed. Code enrolment (for machines with no browser) is on; it can be phished like any
  device-code flow and can be turned off (`deviceCodeFlow`).
