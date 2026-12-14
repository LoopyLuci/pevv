# PEVV as the secrets layer for other projects

Status: first slices built on branches (see [STATUS](#status-what-works-what-is-tested-what-is-not-done)). Written 2026-12-06.

PEVV is a zero-knowledge vault for people. This document is how the same engine, the same encrypted file and the same crypto
become the place other projects (DevPlat, ComputeFabric, the Email-SMS platform, later others) keep and fetch their secrets, without
a second vault design and without anyone pasting a key into a config file.

## 1. Goals and non-goals

Goals

- One place a person edits secrets (PEVV, any client), many programs that read them.
- No new cryptography and no new file format. Programs read and write the **existing** `luciverse.pevv` file through the **existing**
  engine (`src/pevv/vault.ts`), so a vault they touch still opens in the web app, the extension, the desktop app and Android.
- No plaintext on disk and no key in a log, a URL, an argument list or an error message.
- A project that cannot or will not run Node can still use it: the interface is a small line protocol on stdin/stdout, plus a Rust
  client for the Rust projects.

Non-goals (for now)

- A network server. PEVV's invariant 7 (no network outside `src/pevv/host/`) holds: the headless program speaks only to its parent
  process. Anything that crosses machines does so as the encrypted file, through the sync PEVV already has.
- Replacing a project's own at-rest store where it is good enough (ComputeFabric's vault is sealed by DPAPI and delivers by
  reference to workers). PEVV feeds it; it does not replace the delivery path.
- Making a stolen key file harmless. It cannot be (section 5).

## 2. What each project uses PEVV for

| Project | Secrets it has today | Use PEVV for | First slice |
|---|---|---|---|
| **DevPlat** | CI secrets per repository (XChaCha20-Poly1305 under `secret.key`), the fabric token, SMTP/LDAP/OIDC passwords as sealed settings, deploy and signing keys | Project environment variables and API keys that a pipeline job asks for by name (`secrets: [NAME]`); deploy keys; a person edits them in PEVV, DevPlat never stores them | **Built**: `pevv_*` settings; a trusted job's missing secrets are read from the job's PEVV environment, masked like repository secrets |
| **ComputeFabric** | The fabric vault (`{"secret": "name"}` references, AES-256-GCM, key sealed by DPAPI), node keys, API tokens, `abp.token_ref` | Source of truth for secrets a person types; `cf` injection of tokens into the environment of a command; later a PEVV-compatible export of the fabric vault | **Built**: `cf secret import-pevv` copies PEVV variables into the fabric vault by reference; `pevv-headless run -- cf ...` injects `CF_*` tokens for a command |
| **Email-SMS platform** | Account credentials and app passwords, DKIM and TLS private keys, SMS provider keys, per-user secrets | Operator secrets (DKIM keys, provider API keys, TLS keys) read at start-up from a scoped service vault; the per-user secure vault later as ordinary PEVV vaults the user owns | **Design and adapter only** (the project is being built by another session; nothing in its tree was touched). See [section 7](#7-email-sms-platform) |
| **Others** | See [section 8](#8-other-projects) | | Not started |

Why not one shared vault for everything? A scoped **service vault** per machine or service (section 4.3) holds a copy of only what
that service needs. Losing a build server then loses the CI environment, not the owner's whole vault.

## 3. The interface

Three layers, smallest first. Everything above the file format is new code; nothing below it changes.

```
 your program ---- Rust: pevv-client crate  ------+
 (any language) -- JSON lines on stdin/stdout ----+--> pevv-headless (Node, one file) --> vault file (ciphertext)
 a shell/CI step - pevv-headless env | run | get -+            |  same engine as the apps         + key file
                                                              +--> src/pevv/vault.ts, crypto.ts, cli.ts (unchanged)
```

### 3.1 The program: `pevv-headless`

Built with `npm run build:headless` to `dist-headless/pevv-headless.mjs`: one file, Argon2id WebAssembly included, needs Node 20+ and
nothing else. Source: `src/pevv/headless/` (`core.ts` engine wrapper, `protocol.ts` wire handling, `provision.ts`, `node.ts` CLI).

Unlock, one of (never more):

| Option | Use | Notes |
|---|---|---|
| `--key-file FILE` (or `PEVV_KEY_FILE`) | Machines with no person | A `.pevvkey` for a `usb-key` slot: the **existing** slot type, so no format change. On POSIX the file must not be readable by others |
| `--password-env NAME` | Short-lived jobs where a secret store already injects a password | The password sits in the child's environment, which other processes of the same user can read on some systems. Weaker |
| `--password-stdin` | A person at a terminal; one-shot commands only | Not allowed with `serve`, which uses stdin for requests |

Commands:

```
pevv-headless serve     --vault F UNLOCK [--writable]          line protocol (3.2)
pevv-headless env       --vault F UNLOCK [--project P]... [--env E]... [--only NAME]... [--format json|dotenv]
pevv-headless names     --vault F UNLOCK [--project P]... [--env E]...      names only, never values
pevv-headless get REF   --vault F UNLOCK
pevv-headless set REF   --vault F UNLOCK            value on stdin
pevv-headless run       --vault F UNLOCK [--project P]... [--env E]... -- COMMAND ARGS...
pevv-headless provision --vault F UNLOCK --out FILE --key-out FILE [--env E]... [--item TITLE]... [--name LABEL]
```

Exit codes: 0 ok, 2 usage, 3 cannot unlock or not a vault, 4 not found, 1 anything else.

Selecting variables is **exactly** the desktop `pevv run` logic (`src/pevv/cli.ts`, reused, not copied): a project is the program id
`project:NAME` and uses the environment linked to it in PEVV (Settings, Project environments), else the active one; `--env` names an
environment; several sources merge in order and a later one wins; the vault's value replaces the parent's variable and `run` lists the
replaced **names** on stderr. A project that is not linked falls back to the vault's active environment, which is surprising for a
service: **prefer `--env` in automation** (DevPlat does).

References (`REF`): `env:prod/DATABASE_URL`, `env:DATABASE_URL` (active environment), `item:Mail DKIM example.test` (the item's
main secret: password, key, private key or notes), `item:Relay account#username` (a named field from a fixed list). Passkey items and
their key material are unreachable by design.

### 3.2 The protocol, `pevv-headless/1`

One JSON object per line (UTF-8, `\n`) in each direction, one request at a time, replies in order. Lines over 1 MiB are refused.

```
-> {"id":1,"op":"hello"}
<- {"id":1,"ok":true,"protocol":"pevv-headless/1","vault":"<id>","rev":7,"entries":12,"environments":["dev","prod"],"activeEnv":"dev","writable":false,"warnings":0}
-> {"id":2,"op":"env","envs":["prod"],"only":["DATABASE_URL"]}          (also "projects":[...])
<- {"id":2,"ok":true,"vars":{"DATABASE_URL":"..."},"sources":[{"kind":"env","name":"prod","env":"prod"}]}
-> {"id":3,"op":"names","envs":["prod"]}            <- {"id":3,"ok":true,"names":["API_TOKEN","DATABASE_URL"],"sources":[...]}
-> {"id":4,"op":"get","ref":"env:prod/DATABASE_URL"}    <- {"id":4,"ok":true,"value":"..."}
-> {"id":5,"op":"set","ref":"item:Mail DKIM#notes","value":"...","kind":"note"}   <- {"id":5,"ok":true,"rev":8}
-> {"id":6,"op":"lock"}                              <- {"id":6,"ok":true}        then the program exits
<- {"id":7,"ok":false,"error":{"code":"not-found","message":"no such variable"}}
```

Operations: `hello`, `status`, `names`, `env`, `get`, `set` (only with `--writable`; `kind` is `note` or `apikey`), `lock`.
Error codes: `bad-request`, `not-found`, `ambiguous`, `locked`, `read-only`, `wrong-credentials`, `bad-vault`, `conflict`, `io`. Messages are
fixed text and never contain a value, a key or any text from the vault. A reply never echoes the request, so a value sent with `set`
does not come back. `id` is any string or number and is returned unchanged. A new protocol version gets a new `protocol` string;
`hello` is how a client checks.

Writes re-read the file first, change one item through the engine (`putEntry`, which bumps `rev`, re-seals the meta and keeps the item
history), then replace the file atomically (temp file, then rename, owner-only, under a lock file) and **refuse if the file's `rev`
moved meanwhile** (`conflict`). Another PEVV client that rewrites the file is picked up on the next request; the desktop app already
watches its file for outside changes. Two writers at the same instant lose cleanly instead of silently.

### 3.3 The Rust client: `clients/rust/pevv-client`

A small crate (`serde_json`, `zeroize`). `Pevv::start(&Config)` spawns `node pevv-headless.mjs serve ...`, checks `hello`, and offers
`status`, `names`, `env`, `get`, `set`, `close`. Values come back as `Secret`: `Debug` and `Display` print `***`, memory is wiped on
drop, `expose()` reads it. Errors carry the remote code. It is one file with no project-specific code, so a project that wants no new
path dependency vendors it as a module; ComputeFabric and DevPlat do (their `Cargo.toml` rules need the owner's approval to add a path
or git dependency, so that proposal is in each project's doc). **Licence:** all of PEVV, this crate included, is MIT (relicensed 2026-12-06 at the owner's decision).

### 3.4 Scoped service vaults: `provision`

```
pevv-headless provision --vault master.json --key-file master.pevvkey \
    --out service.pevv.json --key-out service.pevvkey --env prod --item "Mail DKIM example.test" --name "mail node"
```

Unlocks the master vault, creates a **new vault** (new id, new vault key) holding copies of only the named environments and items,
adds one `usb-key` slot and **removes the password slot**, and writes the vault and its key file (never overwriting an existing
file, mode 0600). The service holds ciphertext it can open only with its key file; the master password and the master key are not in it,
and nobody can open it by guessing a password. It is a **copy**: changing a value in the master vault does not change it. To update, provision a
new pair, swap them, delete the old pair. It opens in every PEVV client that can use a key file (unit-tested against the plain engine;
not tried in a UI).

## 4. Threat model changes

### 4.1 What is new

Until now PEVV's vault key existed only in the memory of a vault a person had just unlocked. Headless use adds a **machine that
unlocks without a person**, which means a credential at rest on that machine:

| New thing | What it is | Who can use it |
|---|---|---|
| Key file (`.pevvkey`) on a service host | A 32-byte bearer secret that opens one service vault | Anyone who can read the file **and** the service vault. It is the same strength as the secrets it protects: a stolen pair is a full compromise of that scope, offline, with no rate limit |
| Plaintext in a child process | `pevv-headless` holds the decrypted service vault in memory while it runs; `run` puts values into a child's environment | Same user and admin on that machine. Environment variables can be read by other processes of the same user on Windows and Linux |
| Unattended writes | `set` changes the file with no person present | Anyone who can start the program with `--writable` and the key |

### 4.2 What does not change

The file format, the KDF floors, AEAD with bound AAD, the sealed index (a service vault rejects a tampered or rolled back entry like
any vault), exact-origin fills, no network from the engine, and the master vault's key never being written anywhere.

### 4.3 What this design does about it, and what it does not

Does: scoped service vaults (a build server cannot read mail keys); no password slot on a service vault; the key file refused if
group- or world-readable (POSIX); `set` off unless `--writable`; passkey items unreachable; values never in logs, errors, the process list
(key and password by file or environment, never an argument) or the reply to a write; `.pevvkey`, `*.pevv.json` and `*.vault.json` are
ignored by PEVV's `.gitignore` (the other projects should ignore them too); wrong-key and not-found failures exit non-zero and say
nothing about values.

Does **not** (said plainly):

- **A stolen key file plus its vault cannot be revoked.** Only rotating the secrets at their source helps. Plan for it: scope small,
  rotate on a schedule, and provision a new pair to replace an old one.
- **No second factor.** A `usb-key` slot is a full unlock; `require.totp` and the passkey requirement are client-side gates that headless
  does not ask for (PEVV's own threat model already says those gates are not the cryptographic boundary).
- **No per-program approval.** The desktop `pevv` command asks a person the first time each program connects and binds the answer to the
  program's hash. Headless has no person; holding the key file is the approval. Do not give the key to a program you would not give the secrets.
- **No audit trail yet.** The device-local audit log (`lv-pevv-audit-<id>`) is a browser/desktop feature; `pevv-headless` does not write one.
  Callers should log names and counts (DevPlat and `cf secret import-pevv` do; they never log values).
- **Node cannot wipe memory.** Values are strings in a V8 heap until collected. The Rust client wipes its copies; the child cannot.
- **Key storage is a file.** DPAPI, Keychain, Secret Service and `systemd-creds` sealing of the key file are not built (section 6, phase 3).
- **Sync is not involved.** A service vault is not merged with the master vault. That is deliberate (no write path from a build server
  into the master), and the cost is that it goes stale until re-provisioned.

## 5. Per project

### 5.1 DevPlat (`LoopyLuci/DevPlat`, branch `integration/pevv-secrets`)

- Administration, Settings, PEVV: `pevv_enabled`, `pevv_program`, `pevv_vault`, `pevv_key_file`, `pevv_environment` (default `ci`),
  `pevv_node`. Paths only; DevPlat stores no secret for this.
- When a **trusted** job starts, for each name in its `secrets:` list that the repository's own secrets do not supply, DevPlat starts
  `pevv-headless serve` with the key file, asks `names` for the job's environment (the job's `environment:` or the default), then `env`
  with `only` set to the names that exist. Values join the job's secret map, so they are masked in logs like repository secrets and never stored by DevPlat.
- Repository secrets win. A name PEVV lacks is left out (as a missing repository secret is). A vault that cannot be read, or a missing
  environment, **stops the job's start** with a message that contains no value. Runs from forks get nothing.
- Branch-protection and permission code is untouched: it still decides which job runs and whether it is trusted.

### 5.2 ComputeFabric (`LoopyLuci/ComputeFabric`, branch `integration/pevv-secrets`)

- GUI-DESIGN D17 keeps secrets in the fabric vault. That stays: workers still get values by reference from the owner, sealed at rest by
  the OS, masked in logs. PEVV becomes where a person edits them.
- `cf secret import-pevv --program pevv-headless.mjs --vault V --key-file K --env prod [--prefix pevv/] [--to NODE | --any] [--dry-run]`
  reads variables through the protocol and writes each with `secrets.set` (default `send_to`: this machine only). It prints names and
  counts. Names the fabric vault refuses (it needs a leading letter or digit) are skipped and counted, not rewritten.
- CLI injection needs no code: `pevv-headless run --env prod -- cf call ...` puts tokens in `cf`'s environment for one command.
- Later (not built): the fabric vault exported as a PEVV-format vault so the owner can browse it in PEVV; a worker-side
  `{"pevv": "env:prod/NAME"}` reference (changes the spec wire format, so it is a design decision, not a slice).

### 5.3 Email-SMS platform

See section 7.

## 6. Phased plan

| Phase | What | State |
|---|---|---|
| 1 | Headless core, CLI, protocol, scoped service vault, Rust client, tests | **Built** on `integration/headless-core` (PEVV) |
| 2 | DevPlat and ComputeFabric first slices | **Built** on `integration/pevv-secrets` in each; not merged |
| 2b | Email-SMS `SecretSource` (file / ComputeFabric vault / optional PEVV) | Reference adapter **written** in the notes folder; that project builds the trait itself |
| 3 | Key file sealed by the OS (DPAPI, Secret Service, `systemd-creds`); an audit log for headless use; `provision --refresh` that keeps the same key file; a `--writable` approval flow | Not started |
| 4 | Fabric vault <-> PEVV-format export; a `{"pevv": ...}` reference in ComputeFabric specs; DevPlat per-repository PEVV environment mapping and an "update from PEVV" button | Not started, needs decisions |
| 5 | Other projects (section 8) | Not started |
| 6 | An independent review of the headless code before any production secret goes through it (PEVV has had no audit at all) | Not started |

Rule for every phase: no change to the vault format, AAD strings or HKDF labels.

## 7. Email-SMS platform

Read-only look at the Email-SMS-Platform repository on 2026-12-06: Rust workspace `mailcore`, `mailnet`, `mailstack`, no commits yet, other
session still building. Nothing there was changed. What the platform will hold and where PEVV fits:

| Secret | Where it should live | How it is read |
|---|---|---|
| DKIM private keys (per domain and selector) | PEVV item `Mail DKIM <domain>` (note field holds the PEM) in the **mail node's service vault** | At start-up and on rotation, `get item:Mail DKIM example.com`; keep in memory only, never in the database |
| TLS private keys, ACME account key | Item per key, same service vault | Same |
| SMS provider API keys, upstream relay credentials | Environment `mail-prod`, variables `SMS_PROVIDER_KEY`, ... | `env --env mail-prod` at start-up |
| User passwords (account login) | **Not PEVV.** They stay Argon2id hashes in `mailcore` | n/a |
| Users' app passwords, mailbox secrets | A user's own PEVV vault in whatever client they use (the "per-user secure vault"); the platform stores only the ciphertext file the user syncs | Platform never holds the key |

The platform's own `SecretSource` (being built by that project, not in this repository) has three sources: a **file** source (development
and simple installs), the **ComputeFabric vault** (when the node runs under `cfd`), and an **optional PEVV** source. PEVV is one provider
behind the trait, never a hard dependency: a build without the PEVV source must work, and the platform must start with only the other two.
What PEVV needs from that project:

- Depend on the MIT client `clients/rust/pevv-client` of branch `integration/headless-core` (PEVV) by a **vendored copy** (one file,
  `src/lib.rs`, plus `zeroize` and `serde_json`); `node clients/rust/check-copies.mjs <copy>` fails if the copy drifts. A path or git
  dependency needs the owner's approval, so none is assumed.
- Map the trait onto the client: `get(ref)` is `PevvClient::get("item:Mail DKIM example.com#notes")`, `env(envs)` is `env(...)`. Secrets
  are held as the client's `Secret` type, which prints `***` and is zeroed on drop.
- Run `pevv-headless` against a **service vault** made with `provision` (own key file, no password slot), never against a person's vault.
- Keep DKIM, TLS and ACME keys behind the trait so a rotation is one `set`; unattended writes need the writable flag and a person's decision.

A reference implementation (`SecretSource`, an environment source, a PEVV source) and a hand-over note are in the shared notes folder
(`email-sms-pevv-adapter/`), written there instead of into their tree; use it only as a starting point for the PEVV source.

## 8. Other projects

Not started. Candidates seen by name in the owner's projects folder that very likely hold API keys, tokens or credentials: `ABP-Private` and AgenticBotPlatform
(its tokens are already read from the fabric vault by `abp.token_ref`), `ModelMistress` (hub and API tokens), `CacheIt`, `Luciverse`, `AnonProxy`,
`OctopusConnectors`, `CryptoMiner` (wallet and pool credentials: keep wallet keys out of any unattended vault), `BrowzeIt`, `PassFind`. A
look at each project's own docs is needed before proposing a slice; this list is a to-do, not a finding.

## 9. Decisions for the owner

Decided by the owner (2026-12-06):

1. **Licence: MIT for all of PEVV** (it was GPL-3.0-only; the owner is the sole author, so relicensing needs no one else's consent).
2. **Client distribution: each project carries its own copy** (so each builds alone, with no path or git dependency). Where both run on
   one machine they share one local copy: the canonical source is `clients/rust/pevv-client`, and `node clients/rust/check-copies.mjs
   <copy>...` fails if a vendored copy drifts (each copy differs only by its first line). Update the copies from the canonical file in one
   step and run the check. Nothing is shared at build time, so no `Cargo.toml` path or git dependency is needed.

Still open, with a recommendation for each:

3. **DevPlat mapping.** Keep environment-only (built). A per-repository table risks falling back to the wrong environment; add it only if a
   real second consumer needs it.
4. **ComputeFabric `{"pevv": ...}` spec reference.** Do not add it. `cf secret import-pevv` copies values into the fabric vault, so the wire
   format and every node stay unchanged and PEVV is only needed at import time. Revisit if values must rotate without re-importing.
5. **Where service vaults and key files live.** One folder per host outside any repository and outside synced or backed-up folders
   (for example `%ProgramData%\<project>\pevv\` on Windows, `/etc/<project>/pevv/` mode 0700 on Linux), one service vault and one key file
   per consuming service, readable only by that service's account. Never put a key file next to its vault. Rotate by provisioning a
   new vault and deleting the old pair.

## 10. PEVV ID: sign-in and machine identity

Sections 1 to 9 are about **secrets** and hold as written: `pevv-headless` opens no connection. **Sign-in** is a separate program,
the PEVV ID server ([IDENTITY.md](IDENTITY.md)). It never holds a vault key, and a PEVV ID account does not open a vault. A project
can use either, or both. Section 7's "user passwords are not PEVV" still holds for a project that keeps its own accounts; one that
adopts PEVV ID stops storing passwords altogether.

| Consumer | Signs people in with | Proves programs with |
|---|---|---|
| A web application | OpenID Connect (`/oauth/`) | service identity, then a `pv1` token |
| An API or Git server | (accepts tokens) | `ResourceServer` in TypeScript, `verify_access_token` in the Rust crate, or `/oauth/introspect` |
| A command-line tool or daemon | `git-credential-pevv`, or the client's device enrolment | device key or service key; never a stored password |

### 10.1 DevPlat: adoption plan

The owner's aim: DevPlat has its own login, built on PEVV, and nobody sees Git's credential prompt. Nothing in DevPlat has been
changed. Names below are from its working tree on 2026-12-12.

**Stage 0, no code: web sign-in (tried).** DevPlat's existing OpenID Connect client works with PEVV ID. Checked with a throwaway
data folder and an unchanged debug build, both on loopback `http`: DevPlat sent the browser to PEVV ID, took the code, verified the
RS256 ID token and signed the new user in; the same callback a second time did not.

1. In PEVV ID, Administration, Applications: add DevPlat with redirect `<base_url>/api/v1/auth/oidc/callback`, scopes
   `openid profile email`, algorithm RS256 (DevPlat reads RS256 and ES256), with a secret, no consent screen.
2. In DevPlat, Administration, Settings: `oidc_enabled`, `oidc_issuer`, `oidc_client_id`, `oidc_client_secret`, `oidc_label`, and
   `oidc_create_accounts` if unknown people may get an account.
3. Existing users connect their account under Settings, Sign-in. Do this before turning passwords off.

**What stops this in production.** PEVV ID requires the post-quantum key exchange X25519MLKEM768. DevPlat's outgoing TLS
(`reqwest` on rustls with `ring`) has no ML-KEM, so it cannot reach an `https` PEVV ID server. Either start PEVV ID with
`--allow-classical-tls` (which makes **everything** it serves only classically protected) or, better, do stage 1 step 1 first.

**Stage 1: tokens for Git and the API.** After this `git push` uses `git-credential-pevv` and never prompts.

1. TLS: move DevPlat's rustls, tokio-rustls, reqwest and ACME features from `ring` to `aws-lc-rs` with `prefer-post-quantum`. That
   gives hybrid key exchange both to PEVV ID and, as important, on DevPlat's own listener, which carries the tokens. `aws-lc-sys`
   needs a C compiler on the build machine.
2. Verification: vendor `clients/rust/pevv-id` (its `verify_access_token`, `trusted_keys`, `KeySet`, `AccessClaims`) as is
   done for `pevv-client`. DevPlat has `ml-dsa` 0.1.2; the crate asks for 0.1.3.
3. Settings, editable under Administration (DevPlat's own rule): `pevv_id_enabled`, `pevv_id_issuer`, `pevv_id_fingerprint`
   (from `pevv-id fingerprint`), `pevv_id_audience` (DevPlat's base URL). Register that audience in PEVV ID with DevPlat's scope
   names (`devplat_core::auth::SCOPES`).
4. `devplat` fetches `/.well-known/pevv-id`, keeps only keys that chain from the pinned fingerprint, caches them, and refetches on
   an unknown key id. `devplat-core` gets the verification and the mapping, not the fetching (it has no HTTP code).
5. `app::principal`: a `Bearer` value, or a `Basic` password (older Git), starting with `pv1.` goes to a new
   `Core::pevv_principal`. `githttp::caller` already goes through `app::principal`; check the package registry, OCI, LFS and MCP
   paths for their own parsing.
6. `Core::pevv_principal`: find the user by the **same external identity the web sign-in links** (provider `oidc`, subject
   `"<issuer> <sub>"`; the ID token and the access token carry the same `sub`). Never match on the name. Then `principal(user, ...)`,
   which refuses disabled accounts.
   **Pitfall:** `Principal.scopes == None` means every scope. Always pass `Some(intersection of the token's scopes and SCOPES)`,
   empty included.
7. Tokens are about 5 KB (over 7 KB inside `Basic`): check the header limit of any proxy in front, 16 KB or more.
8. Revocation: offline verification accepts a token for up to 10 minutes after a device is revoked. Use introspection where that is
   too long.
9. On each developer machine: `git-credential-pevv login https://git.example --issuer https://id.example --pin <fingerprint>`, then
   the two `git config` lines it prints.
10. Tests DevPlat should add: a real push and clone with a PEVV token; wrong audience, wrong issuer, expired, one signature of the
    two altered, unlinked user, disabled user, a token without `repo:write` pushing, a protected branch.

Branch protection and permissions need no change: the token becomes a `Principal` and takes the same road as every other.

**Stage 2: DevPlat's login page.** DevPlat's page shows one button that goes to PEVV ID; PEVV ID's pages are the login, named after
the product through `appName` in its `config.json`. Add a DevPlat setting that turns local password sign-in and self-registration
off, keeping one administrator with a password as a way back in. SSH keys and existing `dpt_` tokens keep working until removed.

A password form **inside** DevPlat's own pages is not proposed. PEVV ID refuses a browser session from another origin on purpose;
allowing it would let the embedding site's script see the password. It would also mean either sharing a host name (both use
`/api/v1/`) or opening the API to other origins. If the owner wants the form itself to live in DevPlat, that is a design change to
decide, not a configuration.

**Stage 3: runners, agents and organisations (design; nothing in DevPlat is changed, and PEVV ID needs no new code for it).**

1. *Runners as service identities.* Each runner gets a PEVV ID service identity (an administrator registers its public key
   under Administration > Services, with `grants: {"<devplat audience>": ["runner:claim", ...]}`). A runner signs a `pa1`
   assertion with its key and receives a 10-minute `pv1` token with `kind: service`. DevPlat verifies it as in stage 1 and maps
   `(iss, sub)` of a *service* to a runner record (a new table, never a user). The scopes of the token are the runner's
   rights; DevPlat adds the scope names it needs to its audience (`devplat_core::auth::SCOPES`). Job credentials stop being
   stored: a job gets a token when it starts and none is kept. A runner's key is revoked by disabling or removing the service
   in PEVV ID; introspection (below) makes that immediate.
2. *`pvt_` API tokens for agents.* A person makes one in the account page: audience = DevPlat, scopes, an expiry. DevPlat calls
   `POST /oauth/introspect` (form: `token`, `client_id` = its audience, `client_secret` = the secret shown once when the audience
   was registered) and reads `active`, `sub`, `username`, `scope`, `exp`, `orgs`. Same mapping as a person's `pv1` token
   (`provider oidc`, subject `"<issuer> <sub>"`), same pitfall: pass `Some(scopes)`, empty included. Cache an `active` answer for
   at most 30 seconds, and nothing when `active` is false.
3. *Organisations and teams from the token.* Register the audience with `groups: true`; tokens then carry
   `orgs: [{id, name, role, teams}]`. DevPlat maps an org `id` (never the name) to its own organisation, and decides what `owner`,
   `admin`, `member` and each team may do. Membership is refreshed on every new token (10 minutes), or at once through
   introspection.
4. *Order.* Runners first (smallest change: one table and one mapping), then `pvt_` tokens (the introspection call), then groups.
5. *Tests DevPlat should add.* A runner token for a disabled service; a service token presented where a person's is expected
   (`kind` check); a `pvt_` token after revocation; an `orgs` claim that loses a member; a token for another audience.

What PEVV ID already offers for this (no new code): service identities with per-audience grants, the assertion grant, `pvt_`
tokens, introspection for all three token kinds, organisations and teams in the token. Email-SMS shows the receiving side in Rust
(`crates/mailstack/src/pevv_auth.rs`).

### 10.2 ComputeFabric, Email-SMS and others

**Email-SMS (Mailstack), 2026-12-14, on its branch `feat/pevv-id-finish`.** Web sign-in through OpenID Connect (linking, optional
mailbox creation, an administrator's password as the way back in). The API accepts `pv1` access tokens: verified offline with
the vendored `pevv-id` crate (`verify_access_token`, pinned fingerprint), optionally checked with `/oauth/introspect` on every
request, each behind a switch under Admin (both off by default); tested against the built PEVV ID program with a valid token,
wrong audience, expired, revoked, unlinked, disabled and altered tokens. The desktop app signs in with PEVV ID (it is the web
client in a window). The Android SMS gateway does not: a phone is a device and enrols with a one-use code, and a PEVV ID device
key needs an ML-DSA signer Android lacks before API 36. TransferDaemon's Mail page switch is not wired; what it needs is
listed in Email-SMS `docs/TRANSFERDAEMON.md`.

**ComputeFabric and others:** not looked at in detail for sign-in. The pieces they would use: a service identity per node
(`pevv-id` crate), `verify_access_token` on the receiving side, OpenID Connect for any web interface.

## Status: what works, what is tested, what is not done

This section is about the secrets layer (sections 1 to 9); PEVV ID has its own in [IDENTITY.md](IDENTITY.md#status).

Updated 2026-12-06. Committed on local branches only; nothing is pushed or merged. PEVV: `integration/headless-core`; ComputeFabric and
DevPlat: `integration/pevv-secrets` (each in its own repository).

Works and tested (test names are in `tests/unit/pevv.headless.test.ts`, the Rust tests listed in each project's doc):

- Headless unlock by key file or password; variable selection identical to `pevv run`; `names` without values; single-value `get`;
  `set` with history kept, atomic replace and conflict refusal; the line protocol including bad input; `run` with exit-code passthrough;
  `provision` (only the named scope, key file opens it, master key and password do not, no password slot, master unchanged); fail-closed paths.
  Tests run the real built program as a child process.
- Rust client against the real program with a fixture vault (3 unit, 2 integration; clippy `-D warnings` and rustfmt clean).
- DevPlat: `cargo test --workspace` passed (all 110-odd tests incl. 2 new integration tests and 2 unit tests; WSL and Mercurial variables
  not set so those tests skipped themselves), web `npm test` (16) and `npm run build`. The integration tests use a real `Core` with a
  repository and a pipeline run, and the real program.
- ComputeFabric: `cargo test -p cf-bin` passed (4 unit, 2 guard, 2 new integration tests against an in-process node over HTTP). **The
  whole workspace (728 tests) and `scripts/ci-local.ps1` were not run**; the change touches only `cf-bin` and `Cargo.lock`.
- Re-run after the MIT change: PEVV lint, typecheck and 439 tests; the client's 5 tests, clippy and rustfmt; `cargo test -p devplat` and `-p cf-bin`.

Licence inventory for the MIT relicensing (2026-12-06; `package-lock.json` fields and `cargo license`, not a legal review):

- npm, shipped (prod) dependencies: MIT, 0BSD, Apache-2.0 only. Dev-only tools also include ISC, BSD, BlueOak, CC-BY-4.0 (a data package), Python-2.0 and
  12 MPL-2.0 packages; none is shipped, so nothing conflicts.
- Transport crate (`transport/pevv-transport`): all MIT, Apache-2.0, CC0, Unlicense, Zlib or BSD, or dual-licensed with one of those. One crate offers
  LGPL-2.1-or-later only as one choice among `Apache-2.0 OR LGPL-2.1-or-later OR MIT`; take MIT.
- Desktop crate (`desktop/src-tauri`, about 680 crates): permissive, plus 7 MPL-2.0 crates (`cssparser`, `selectors`, `dtoa-short`, `option-ext`,
  and others). MPL-2.0 is file-level copyleft and allows shipping inside an MIT program as long as those files stay available under MPL-2.0 and
  are not modified. `pevv-desktop` now declares `license = "MIT"` and the Tauri bundle carries `license`, `licenseFile` and the copyright. The path crates
  `transferd-*`, `relayd` and `ring-channel` belong to the TransferDaemon project (MIT per `docs/TRANSPORT.md`); their manifests have no
  `license` field and should get one there, not here.
- Not run: `cargo deny` (not installed), the Android Gradle dependencies, the extension bundles. No conflict with MIT was found where checked.

Not done, or not verified:

- Nothing has been run against a real vault, a real DevPlat server with a real runner, or a running `cfd` node. The fixture vault holds made-up values.
- The automated tests ran on Windows 10 with Node 24 only. By hand, in WSL (Ubuntu, Node 22, files on a RAM disk), the built program was
  run for the POSIX parts: a key file with mode 644 is refused (exit 3), `run` passes exit code 7 and 143 for a SIGTERM, `set` then `get`
  round-trips, `provision` writes both files with mode 600. The Rust client and the other projects' tests were not run on Linux. macOS: not tried.
  A vault or key file on a Windows drive seen from WSL (`/mnt/x`) has mode 777 and is refused, which is the right outcome but means the
  files must live on the Linux file system there.
- The provisioned vault was not opened in the web, desktop or Android UI.
- No audit log for headless use; no OS sealing of the key file; Node cannot wipe memory.
- `pevv-headless` waits forever on a vault file on a hung disk; a hung child blocks the Rust client's call (callers must time out).
- No independent security review. PEVV has had none either.
- The Email-SMS adapter has not been compiled inside that project (it has no commits and was being edited); it compiles and passes its tests in a scratch crate.
- Sections 8 and the phase 3 to 6 rows are plans.
