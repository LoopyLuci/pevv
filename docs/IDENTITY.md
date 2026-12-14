# PEVV ID: identity and security core

Status: designed 2026-12-12, reviewed once by a second agent before the code (what changed is in
[section 11](#11-design-review)). The [STATUS](#status) section at the end says what is built.

PEVV ID is a self-hosted account server, a browser UI for it, a TypeScript client, a Rust client and a Git credential helper. Other
programs (DevPlat, ComputeFabric, the Email-SMS platform, later others) use it for sign-in and for machine identity, the way they use
the vault for secrets ([INTEGRATION.md](INTEGRATION.md)).

## 1. Goals and non-goals

Goals

- Accounts with email verification, invitations, recovery, sessions, roles, organisations and teams, an audit log.
- Sign-in where the password never leaves the client, with second factors (authenticator apps, security keys and passkeys, recovery
  codes) and step-up checks for sensitive actions.
- Programs prove who they are with keys, not typed passwords, and get short-lived tokens. `git push` never prompts.
- Other software signs in with OpenID Connect.
- Post-quantum protection wherever a standard and a reviewed library exist, and a plain statement wherever they do not.
- Runs on one machine with no other service: one program, one database file, one key file.

Non-goals (for now)

- Changing the vault. The vault format, AAD strings and HKDF labels do not change. PEVV ID never holds a vault key or a master
  password, and a PEVV ID account does not unlock a vault.
- High availability or clustering. One server process per database.
- SAML, LDAP, social sign-in, SCIM, hardware attestation policy (FIDO MDS), SMS codes (SMS is a weak factor and is not offered).
- Renaming accounts or organisations.
- A home-made transport protocol. Confidentiality and server authentication in transit are TLS.
- Inventing cryptography. Primitives come from OpenSSL (through Node), RustCrypto / dalek, noble and opaque-ke. What is ours is the
  token format and the way the pieces are composed; it has had no independent audit.

## 2. Parts

| Part | Where | Runs on |
|---|---|---|
| Shared formats (hybrid signatures, tokens, key set) | `src/pevv/id/shared/` | browser and Node |
| Server program | `src/pevv/id/server/`, built to `dist-id/pevv-id.mjs` | Node 24.7+ with OpenSSL 3.5+ |
| TypeScript client | `src/pevv/id/client/` | browser and Node |
| Account UI | `src/pevv/id/ui/`, entry `account.html`, served by the server | browser |
| Rust client and `git-credential-pevv` | `clients/rust/pevv-id/` | Windows, Linux, macOS |

The server is a separate program. The vault clients keep invariant 7: no file under `src/pevv/` outside `host/`, `id/server/` and
`id/client/` opens a network connection, and nothing outside `id/` imports them.

## 3. Threats

| Attacker | What protects | What does not |
|---|---|---|
| Steals the database only | OPAQUE records and TOTP secrets are sealed (AES-256-GCM, bound to their row) under the data key, which is in the key file, not the database. Tokens and codes are stored as hashes. | Names, emails, roles and the audit log are readable |
| Steals database **and** key file, or controls the server | Passwords still need an offline Argon2id search per user | The attacker can sign tokens and change anything. A quantum computer could derive each user's OPAQUE client key from a record and sign in without the password |
| Records traffic today, has a quantum computer later | TLS 1.3 with X25519MLKEM768, required by default. OPAQUE's blinding also hides the password inside the exchange | **With classical TLS (`--allow-classical-tls`, or a proxy without hybrid groups) everything in transit, tokens and codes included, is only classically protected** |
| Active network attacker | TLS; resource servers and `git-credential-pevv` pin the server's hybrid signing key, so tokens and key sets cannot be forged with a forged certificate | TLS certificates are classical today, so a quantum attacker who can intercept live could impersonate the server to a browser |
| Phishing site | Passkeys and security keys are bound to the site's name. OPAQUE never sends the password | A fake page can still draw a password box; TOTP codes can be relayed in real time |
| Tricks a user into approving the attacker's device | Loopback enrolment (default) cannot be completed remotely; code enrolment shows the requester's address and age, expires in 10 minutes and is mailed to the user | Code enrolment can still be phished, as with every device-code flow. An administrator can turn it off |
| Guesses passwords or codes online | Limits with growing delays ([section 6](#6-rate-limits)) | A patient, wide attack on many accounts is slowed, not stopped |
| Steals a browser session | `__Host-` HttpOnly cookie, Origin check, strict CSP, idle and absolute lifetimes | Script running in the UI's origin can act while it runs |
| Steals a refresh token | Rotation; reuse revokes the whole grant | Until the next use by either side |
| Steals a device | Device key sealed by the OS (DPAPI) or an owner-only file; revoke in the UI; idle and absolute expiry | The same user account on an unlocked machine can use it |
| Reads the owner's mail | A reset link alone does not open an account with a second factor | An account with no second factor is as safe as its mailbox |

## 4. Cryptography and its post-quantum status

| Piece | Algorithms | Post-quantum? |
|---|---|---|
| Transport | TLS 1.3, key exchange X25519MLKEM768 (ML-KEM-768, FIPS 203, with X25519); other groups refused unless `--allow-classical-tls` | Key exchange **yes**; certificate signatures **classical** |
| Password sign-in | OPAQUE (RFC 9807): ristretto255, 3DH, Argon2id (`memory-constrained`, 64 MiB) via `@serenity-kit/opaque` | **No** for authentication. No standard post-quantum PAKE exists yet. A recorded exchange does not reveal the password |
| Access tokens, device and service identities, key set, audit head | Ed25519 **and** ML-DSA-65 (FIPS 204); both must verify | **Yes** |
| Data at rest on the server | AES-256-GCM | **Yes** (256-bit) |
| Session, refresh and API tokens, codes | 256-bit random, stored as SHA-256 | **Yes** |
| OpenID Connect ID tokens | per client: RS256 (default), ES256, ML-DSA-65; keys separate from the identity key | Only with ML-DSA-65, which few libraries read yet |
| Passkeys and security keys | offered: ML-DSA-65, EdDSA, ES256, RS256 | **Classical in practice**: authenticators on sale answer ES256 or EdDSA |
| TOTP | HMAC-SHA-1, 160-bit secret (what authenticator apps implement) | Symmetric; adequate, not 256-bit |

The server uses Node's OpenSSL. Clients use `@noble/post-quantum` and `@noble/curves` in TypeScript (noble-post-quantum is **not
independently audited**) and RustCrypto `ml-dsa` with `ed25519-dalek` in Rust (`ml-dsa` has had advisories; keep it current).
Golden vectors and interop tests check that the three agree.

**Signature form.** `message = "pevv-id/1/" + purpose + 0x00 + bytes`; both signatures cover the same message. Purposes: `token`,
`assertion`, `enrol`, `keyset`, `audit`. A verifier requires exactly `Ed25519+ML-DSA-65`: nothing is negotiated, and a missing or
extra part fails. Private keys are two 32-byte seeds; public keys are 32 + 1952 bytes; a fingerprint is SHA-256 of the two public
keys, in hex.

**Signed objects** are `tag.b64url(json header).b64url(json claims).b64url(ed25519).b64url(mldsa)`, signed over the ASCII of the
first three parts. `pv1` = access token (purpose `token`), `pa1` = assertion, `pe1` = enrolment request.

**Trusting the server's key.** `/.well-known/pevv-id` lists the signing keys. Each key after the first is signed by the one before
it. A resource server or Git client is configured with one fingerprint (printed by `pevv-id fingerprint`, shown at `login`); it
trusts that key and every key chained from it. `pevv-id keys rotate` adds a key without breaking any pin.

## 5. Protocol `pevv-id/1`

HTTPS, JSON under `/api/v1/`, the OAuth endpoints under `/oauth/`. Errors are `{"error": code, "message": text}`; messages never
contain secrets and never say whether an account exists. Links in mail are built from the configured issuer, never from a `Host`
header, and carry their token in the URL fragment.

### 5.1 Sessions

Browsers get a `__Host-` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`). A cookie request that changes anything must carry the
issuer as its `Origin` and a JSON body. Programs may ask for the same session as a bearer token (`"token": true`); this is refused
when the request carries an `Origin`, so script in a page never sees a session token. Sessions last 12 hours at most and 1 hour idle.

A session is `mfa` or `full`. An `mfa` session (5 minutes) can only **verify** an existing factor or a recovery code, or sign out.

**Step-up.** Password, email, factors, devices, API tokens, account deletion and everything administrative need proof given in the
last 5 minutes **in this session**: a second factor if the account has one, otherwise the password again. Signing in counts.

### 5.2 Accounts

- **Names** are unique, case-insensitive, and follow DevPlat's rule (letters, digits, `-_.`, 64 at most). A deleted name is never
  given out again. Accounts and organisations have random ids that are never reused.
- **Registration policy:** `invite` (default), `open` or `closed`. The first administrator comes from an invitation printed by
  `pevv-id invite --admin`, never from a default password.
- **Registration** is OPAQUE's two messages; the server stores the record sealed. The password is checked for length and against a
  short common list **on the client**, the only side that sees it. The server cannot enforce a password rule.
- **Email:** verified addresses are unique. A change takes effect only when the new address is confirmed, and the old one is told.
  Without a mail transport addresses stay unverified and are reported as such (`email_verified: false`). With one, an unverified
  account is told so only **after** its password has checked out, and is mailed a fresh link.
- **Change password:** step-up, then a new registration record. Other sessions, refresh tokens and API tokens end; devices and
  passkeys stay (the UI shows them), with a box to revoke devices too.
- **Recovery:** (a) a recovery code stands in for a lost second factor; (b) a mailed reset link (30 minutes, one use) lets the holder
  set a new password, and **the second factor is still required** to finish; (c) an administrator can start a reset that also removes
  second factors: with mail the link goes only to the user, without it the administrator sees it; (d) `pevv-id admin reset` on the
  server itself covers the last administrator. A finished reset ends every session, refresh token, device and API token.
- **Disable and delete:** an administrator can disable an account; its owner can delete it. Every sign-in, grant and introspection
  checks. A resource server that verifies offline can see a revoked token for up to 10 minutes.
- **Unknown names** get OPAQUE's fake response, so sign-in does not say which accounts exist. Reset requests always answer the same
  and mail is queued, not sent inline. Registration under `open` necessarily reveals a taken name.
- Changes to factors, devices and tokens are mailed to the user when mail is configured.

### 5.3 Second factors

| Factor | Rules |
|---|---|
| TOTP (RFC 6238) | SHA-1, 6 digits, 30 s, one step of skew, a used step is never accepted again, secret sealed, must be confirmed once before it counts |
| Passkeys and security keys (WebAuthn, `@simplewebauthn/server`) | exact origin and rpId, challenge single-use (5 minutes) and tied to the sign-in attempt or session that asked, signature counter must not go back, user verification required to sign in without a password |
| Recovery codes | 10 codes of 100 bits, shown once, stored as hashes, each used once, regenerating replaces all |

A passkey with user verification can sign in alone (possession plus PIN or biometric); it gives a `full` session with no password.

### 5.4 Machines and other software

- **Audiences.** A resource server (DevPlat) is registered with its identifier (`https://git.example`), the scopes it understands,
  whether tokens for it carry organisations and teams, and a secret for introspection. A token is for one audience.
- **Access tokens** (`pv1`), 10 minutes. Claims: `iss`, `sub` (random account or service id), `name`, `aud`, `scope`, `iat`, `exp`,
  `jti`, `kind` (`user` or `service`), `device`, `orgs`. About 5 KB, mostly the ML-DSA signature. **A resource server keys its own
  records on `(iss, sub)`, never on `name`**, and checks `iss`, `aud`, `exp` and both signatures. It verifies offline with pinned
  keys, or calls `/oauth/introspect` to see revocations at once.
- **Devices.** The program makes its own key pair and posts an enrolment (`pe1`) **signed with it**, covering issuer, name, audience,
  scopes, time and a nonce. Then either
  - *loopback* (default, same machine): the program listens on `127.0.0.1`, opens the approval page, and after approval the browser
    is sent back to that port with an activation code the program must present; or
  - *code* (no browser on that machine): the program shows a code, the user **types** it on the approval page.

  The page shows name, scopes, audience, fingerprint, requester address and age. Approval needs step-up and is mailed to the user.
  Devices expire after 90 idle days or a year. For tokens the device signs an assertion (`pa1`: `iss`, `sub`, `aud` = the token
  endpoint, `resource`, `scope`, `iat`, `exp` at most 60 s later, `jti` used once). Request parameters outside the signed assertion
  are ignored. No secret is ever sent.
- **Service identities** (CI runner, mail node): an administrator registers a public key with the audiences and scopes it may ask
  for. Same assertion grant.
- **API tokens:** `pvt_` + 256 random bits, shown once, hashed, one audience, with an expiry. Verified by introspection only.
- **OpenID Connect:** discovery, `authorize` (code with PKCE S256 only, exact redirect URI, `iss` in the response per RFC 9207),
  `token` with rotating refresh tokens, `userinfo`, `jwks`, `revoke`, `introspect`. Codes are single-use (60 s) and bound to client,
  redirect URI and verifier; a second use revokes what the first produced. A refresh token used twice revokes the grant, except
  within 10 s of its rotation, when it is only refused. Clients are registered by an administrator with their allowed audiences and
  scopes. `userinfo` and the account API accept only tokens made for the issuer itself.

### 5.5 Git

`git-credential-pevv` implements git's credential protocol. `login` enrols this machine once through the browser. After that `get`
signs an assertion and returns a fresh token, as `authtype=Bearer` when git says it can (`capability[]=authtype`, git 2.46+),
otherwise as the password, with `password_expiry_utc`. It matches scheme, host and port exactly and refuses plain `http` except on
loopback. For a configured host with nothing to give (not enrolled, revoked, server unreachable) it answers `quit=1`: git stops with
a message and **does not prompt**. `store` and `erase` never delete the device key. The host's helper list must be reset first
(`login` prints the two commands), or another helper answers before this one. The device key is sealed with DPAPI on Windows and is
an owner-only file elsewhere.

## 6. Rate limits

OPAQUE lets a client test one password guess per `start`, without ever sending `finish`. So the limit counts **starts**, and a
successful finish gives them back.

| Counter | Free | Then |
|---|---|---|
| name + address (no device cookie) | 5 | 30 s, doubling, 1 h at most |
| name, all unknown devices together | 30 in an hour | refused until the hour ends |
| name + known device (a cookie set at its last good sign-in) | 10 | 30 s, doubling; separate, so a stranger's guessing does not lock the owner out |
| second-factor codes per account | 5 | 30 s, doubling, 1 h |
| address, all authentication routes (in memory) | 60 a minute | refused |

Two ways past a locked name for its real owner: a passkey (not counted here), and a mailed link that makes this browser a known
device. Names that do not exist are counted the same way. Old counters are deleted. Behind a proxy the client address is taken from
`X-Forwarded-For` only when the connection comes from the named `--trusted-proxy`, using the last entry that proxy added.

## 7. Audit log

Every security event is appended with the previous entry's hash (`h = SHA-256(prev || entry)`). `pevv-id audit head` prints the head
signed with the server's hybrid key; `pevv-id audit verify [--head FILE]` walks the chain and checks that a saved head is still in
it. This shows edits, and shows truncation only against a head saved elsewhere. Someone holding the server's key can rewrite history.

## 8. Roles

Account role `user` or `admin`. Organisations have `owner`, `admin`, `member`; teams belong to an organisation. Tokens for an
audience that asked for them carry `orgs: [{id, name, role, teams}]`. What a group may do is the resource server's decision. The last
administrator and the last owner of an organisation cannot be removed, disabled or deleted.

## 9. Running it

```
pevv-id init        --data DIR --issuer https://id.example     # keys.json (owner-only), config.json, id.sqlite
pevv-id invite      --data DIR --admin                          # a one-time registration link
pevv-id serve       --data DIR [--listen 127.0.0.1:8470] [--tls-cert F --tls-key F] [--behind-proxy --trusted-proxy IP]
pevv-id fingerprint --data DIR                                  # the value resource servers pin
pevv-id keys rotate --data DIR
pevv-id audit head|verify --data DIR
pevv-id admin reset --data DIR --user NAME [--remove-factors]
pevv-id backup      --data DIR --out FILE
```

Plain HTTP is allowed only on loopback or with `--behind-proxy`. Behind a proxy, hybrid key exchange is the proxy's job. `keys.json`
must be backed up separately from the database; losing it loses every account. `keys rotate` rotates the identity and ID-token
signing keys, not the OPAQUE server setup or the data key (changing the former means every user registers again).

## 10. Versions

`pevv-id/1` (HTTP), `pv1` / `pa1` / `pe1` (signed objects), suite `Ed25519+ML-DSA-65`. A change to any gets a new name; nothing is
negotiated.

## 11. Design review

A second agent reviewed the first draft. Taken: the custom session-level key exchange and request MAC were removed (they made
nothing confidential, so the draft's post-quantum claim was wrong; transit security is now stated as TLS, with hybrid groups
required); browser sessions became cookies; loopback enrolment, device expiry and code-phishing limits were added; ids and names are
never reused; assertions and enrolments sign every parameter; key pinning and rotation were defined; `mfa` sessions can only verify;
email, recovery, lockout, OAuth and Git helper rules were tightened; sealed values are bound to their row; EdDSA ID tokens were
dropped. Not taken: ML-DSA stays offered to authenticators (the server library verifies it and it costs nothing), and there is no
"undo" link for email changes.

## Status

Updated 2026-12-14. The code is on `feat/pevv-id-finish` (from `integration/headless-core`).

**Built.** Everything in sections 2 and 5 to 9: the server and its command line; accounts, invitations, email, recovery, sessions,
step-up, TOTP, security keys and passkeys, recovery codes, API tokens, devices, service identities, OpenID Connect, token
introspection (`/oauth/introspect`: access tokens of people, devices and services, and `pvt_` API tokens, answered only to the
audience a token is for, so revocation, a revoked grant, a disabled account or a removed device show at once), organisations
and teams, administration, rate limits, the hash-chained audit log; the account pages (English and Spanish), including the
administration pages (users, services, applications, service identities, audit) and the account's sessions, devices, API
tokens and application consents; the TypeScript client; the Rust client and `git-credential-pevv`.

**Hardening in the 2026-12-14 review** (each has a test in `tests/unit/pevv.id.machines.test.ts`):

- The PKCE `code_verifier` must be 43 to 128 characters of the unreserved set (RFC 7636 section 4.1). A short verifier whose hash
  matched the challenge was accepted before.
- Redirect addresses and audiences may not carry a user name or password, and `blob:`, `about:` and `filesystem:` join the
  refused schemes.
- Introspection tests added for a disabled account, a disabled service, a missing or wrong secret, an unknown resource server
  and an oversized token.

Reviewed and found sound, no change: audience, issuer, expiry and both-signature checks (TypeScript and Rust agree); exact
redirect-URI match; PKCE S256 only; single-use codes with grant revocation on reuse; refresh-token rotation with reuse
detection; constant-time comparison of every secret (hashes through `timingSafeEqual`); `__Host-` `HttpOnly` `SameSite=Strict`
`Secure` cookies; Origin rule plus JSON-only bodies as CSRF protection; login and second-factor limits that count starts;
bearer sessions refused when an `Origin` is present; `Cache-Control: no-store` on every reply. Not added on purpose: a
per-address limit on introspection and revocation, because their secrets have 256 bits and a limit would let one bad client
lock a resource server out.

**How it is tested.**

| What | Where |
|---|---|
| Accounts, factors, recovery, lockout, administration, audit; negative and replay cases | `tests/unit/pevv.id.accounts.test.ts` |
| Services, devices, resource servers, introspection, OpenID Connect | `tests/unit/pevv.id.machines.test.ts` |
| TLS refuses X25519, P-256 and TLS 1.2; listening; the built program; the network boundary | `tests/unit/pevv.id.server.test.ts` |
| The three signature libraries agree | `tests/unit/pevv.id.vectors.test.ts`, `clients/rust/pevv-id/tests/` |
| Real `git clone` and `push` with no prompt, hybrid-only TLS, revocation | `tests/unit/pevv.id.git.test.ts` (needs the helper built; skipped otherwise) |
| Page loading and the new-password rule | `tests/unit/pevv.id.ui.test.ts` |
| A consumer: Mailstack accepts `pv1` tokens against the built program (valid, wrong audience, expired, revoked, unlinked, disabled) | Email-SMS `crates/mailstack/tests/pevv_api.rs` |

By hand, in a real browser against a throwaway server: registration, sign-in, authenticator setup, adding and using a security key
(a stand-in written into the page, not hardware), step-up, recovery codes, administrator reset, device approval for the Git helper,
consent, organisations, tokens, Spanish, a phone-width window; no content-security-policy violation. An unchanged DevPlat build signed
a user in through this server's OpenID Connect over loopback `http` ([INTEGRATION.md](INTEGRATION.md#10-pevv-id-sign-in-and-machine-identity)).

**Needs the owner (cannot be done in code).**

- A real YubiKey or other security key test, and a passkey synced by a real provider.
- A public HTTPS certificate for the issuer (tests use loopback `http`).
- An independent security review of the code. The design had one review by a second agent (section 11); the 2026-12-14 review
  above was done by the author of the changes.
- A real SMTP server, an authenticator app on a phone, Linux and macOS runs, a load test and a restore on a second machine.

**Known limits and differences from the design.**

- The Rust client signs ML-DSA deterministically (FIPS 204 allows it; the hedged variant is not used there) and offers only
  X25519MLKEM768 unless told `--allow-classical-tls`.
- The DevPlat build of today cannot reach a PEVV ID server over hybrid-only TLS (its TLS library has no ML-KEM); see INTEGRATION.md.
- TOTP is HMAC-SHA-1 and passkeys are classical in practice; the password exchange is not post-quantum (section 4).
- The Rust client has no `introspect` call; consumers post to `/oauth/introspect` themselves (Mailstack does, with `client_id`
  and `client_secret` in the form).
