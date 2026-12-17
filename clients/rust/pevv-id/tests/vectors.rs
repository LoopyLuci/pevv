// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! The vectors the TypeScript implementation made (tests/unit/pevv.id.vectors.test.ts) must mean the same here.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use pevv_id::{fingerprint, trusted_keys, verify_access_token, Identity, KeySet, VerifyError};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn the_same_seeds_give_the_same_public_keys() {
    let v = vectors();
    let seed = |k: &str| <[u8; 32]>::try_from(B64.decode(text(&v["seeds"][k])).unwrap()).unwrap();
    let public = Identity::from_seeds(seed("ed"), seed("ml")).public();
    assert_eq!(public.ed25519_base64(), text(&v["seeds"]["ed25519"]));
    assert_eq!(public.mldsa65_base64(), text(&v["seeds"]["mldsa65"]));
    assert_eq!(fingerprint(&public), text(&v["seeds"]["fingerprint"]));
}

#[test]
fn pinning_follows_endorsements_and_nothing_else() {
    let v = vectors();
    let set: KeySet = serde_json::from_value(v["keySet"].clone()).unwrap();
    let (issuer, audience, now) = (
        text(&v["issuer"]),
        text(&v["audience"]),
        v["now"].as_u64().unwrap(),
    );
    let keys = trusted_keys(&set, issuer, &[text(&v["pin"]).to_owned()]);
    assert_eq!(keys.len(), 2);
    assert!(trusted_keys(&set, issuer, &["0".repeat(64)]).is_empty());
    assert!(trusted_keys(
        &set,
        "https://evil.example.test",
        &[text(&v["pin"]).to_owned()]
    )
    .is_empty());

    for name in ["token", "rotatedToken"] {
        let claims = verify_access_token(text(&v[name]), &keys, issuer, audience, now).unwrap();
        assert_eq!(
            (claims.name.as_str(), claims.sub.as_str()),
            ("alice", "test-account-id")
        );
        assert!(claims.has_scope("repo:write") && !claims.has_scope("repo"));
    }
    let token = text(&v["token"]);
    let check =
        |t: &str, i: &str, a: &str, n: u64| verify_access_token(t, &keys, i, a, n).unwrap_err();
    assert_eq!(
        check(text(&v["unendorsedToken"]), issuer, audience, now),
        VerifyError::UnknownKey
    );
    assert_eq!(
        check(token, issuer, "https://other.example.test", now),
        VerifyError::Audience
    );
    assert_eq!(
        check(token, "https://other.example.test", audience, now),
        VerifyError::Issuer
    );
    assert_eq!(
        check(token, issuer, audience, now + 700),
        VerifyError::Expired
    );
    assert_eq!(
        check(token, issuer, audience, now - 700),
        VerifyError::NotYetValid
    );

    // Neither signature alone is enough.
    let parts: Vec<&str> = token.split('.').collect();
    for (at, len) in [(3, 64), (4, 3309)] {
        let zeros = B64.encode(vec![0u8; len]);
        let mut forged = parts.clone();
        forged[at] = &zeros;
        assert_eq!(
            check(&forged.join("."), issuer, audience, now),
            VerifyError::Signature
        );
    }
    assert_eq!(
        check(&parts[..4].join("."), issuer, audience, now),
        VerifyError::Malformed
    );
    let suite = B64.encode(br#"{"suite":"Ed25519","kid":"x"}"#);
    assert_eq!(
        check(
            &[parts[0], &suite, parts[2], parts[3], parts[4]].join("."),
            issuer,
            audience,
            now
        ),
        VerifyError::Suite
    );
    assert_eq!(
        check(
            &["pa1", parts[1], parts[2], parts[3], parts[4]].join("."),
            issuer,
            audience,
            now
        ),
        VerifyError::Malformed
    );
}
