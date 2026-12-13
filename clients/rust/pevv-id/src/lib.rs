// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! Client for PEVV ID (protocol `pevv-id/1`, docs/IDENTITY.md): machine identities, short-lived access tokens, and
//! verification of those tokens against a pinned server key.
//!
//! - [`Identity`]: a hybrid Ed25519 + ML-DSA-65 key pair held by a device or service. It signs; nothing secret is sent.
//! - [`Client`]: enrolment and token requests, over TLS 1.3 with X25519MLKEM768 unless told otherwise.
//! - [`trusted_keys`] and [`verify_access_token`]: for a resource server that accepts PEVV ID tokens.
//! - [`store`]: where `git-credential-pevv` keeps its device key (sealed with DPAPI on Windows).

mod http;
mod signed;
pub mod store;

pub use http::{Client, ClientOptions, Enrolment, EnrolmentRequest, Error, Result, Tokens};
pub use signed::{
    fingerprint, trusted_keys, verify_access_token, AccessClaims, Endorsement, Identity, KeyEntry,
    KeySet, PublicKeys, VerifyError,
};

/// The HTTP protocol version.
pub const PROTOCOL: &str = "pevv-id/1";
/// The only signature suite. Both signatures must verify.
pub const SUITE: &str = "Ed25519+ML-DSA-65";

/// Seconds since 1970.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
