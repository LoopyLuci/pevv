# Third-party code

What PEVV ID adds to PEVV's dependencies, why, and under which licence. Licences are taken from the package metadata
(`package-lock.json`, `cargo metadata`), not from a legal review. The vault's earlier dependencies are listed in `package.json`
and the Cargo manifests; the licence inventory for them is in [INTEGRATION.md](INTEGRATION.md).

## npm (server, TypeScript client, account UI)

| Package (pinned) | Licence | Used for | Review status, as published by the project |
|---|---|---|---|
| `@serenity-kit/opaque` 1.1.0 | MIT | OPAQUE (RFC 9807), a WebAssembly build of `opaque-ke` | 7ASecurity pentest and code review (2023); `opaque-ke` reviewed by NCC Group (2021) |
| `@noble/post-quantum` 0.8.0 | MIT | ML-KEM-768 and ML-DSA-65 in clients | **Not independently audited** (self-audit) |
| `@noble/curves` 2.5.0, `@noble/hashes` 2.5.0 | MIT | X25519, Ed25519, hashes in clients | Earlier versions externally audited |
| `@simplewebauthn/server` and `browser` 14.2.0 | MIT | WebAuthn ceremonies | widely used; no audit claimed |
| `nodemailer` 10.6.6 | MIT-0 | SMTP | widely used |

Brought in by `@simplewebauthn/server`: `@hexagon/base64`, `@levischuck/tiny-cbor`, the `@peculiar/*` ASN.1 and X.509 packages,
`pvtsutils`, `pvutils`, `tsyringe` (MIT), `asn1js` (BSD-3-Clause), `reflect-metadata` (Apache-2.0), `tslib` (0BSD).

The server also relies on Node's built-in OpenSSL (ML-KEM, ML-DSA, Ed25519, X25519, AES-GCM, HMAC, TLS) and `node:sqlite`.

## Crates (`clients/rust/pevv-id`)

| Crate | Licence | Used for | Note |
|---|---|---|---|
| `ed25519-dalek` 2 | BSD-3-Clause | Ed25519 | earlier versions audited |
| `ml-dsa` 0.1.3 | Apache-2.0 OR MIT | ML-DSA-65 | **not independently audited**; has had advisories, keep it current |
| `rustls` 0.23 with `aws-lc-rs` | Apache-2.0 OR ISC OR MIT | TLS with X25519MLKEM768 | rustls audited by Cure53 (2020); AWS-LC is AWS's library, C code |
| `ureq` 3 | MIT OR Apache-2.0 | HTTPS | |
| `sha2`, `base64`, `serde`, `serde_json`, `zeroize`, `getrandom` | MIT OR Apache-2.0 | | |
| `windows-sys` | MIT OR Apache-2.0 | DPAPI sealing of the device key | Windows only |

Transitive crates are in `Cargo.lock`. `cargo metadata` shows no copyleft-only or unlicensed crate (`r-efi` offers MIT);
`cargo deny` was not run. `aws-lc-sys` builds C code under several permissive licences at once (ISC, Apache-2.0, MIT,
BSD-3-Clause and others): include their notices when shipping a binary.

