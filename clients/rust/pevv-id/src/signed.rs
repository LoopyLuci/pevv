// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! Hybrid signed objects, `tag.header.claims.ed25519.mldsa65` (base64url parts), and the server's key set.

use std::collections::HashMap;
use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey as EdSigning, VerifyingKey as EdVerifying};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{PROTOCOL, SUITE};

const ED_PUBLIC: usize = 32;
const ML_PUBLIC: usize = 1952;
const ED_SIG: usize = 64;
const ML_SIG: usize = 3309;
const SKEW: u64 = 60;
const MAX_SIGNED: usize = 16_384;

/// Why a token or key set was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Malformed,
    Suite,
    Signature,
    UnknownKey,
    Issuer,
    Audience,
    Expired,
    NotYetValid,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::Malformed => "not a signed object of this kind",
            VerifyError::Suite => "unsupported signature suite",
            VerifyError::Signature => "signature does not verify",
            VerifyError::UnknownKey => "signed with a key that is not trusted",
            VerifyError::Issuer => "from another issuer",
            VerifyError::Audience => "made for another audience",
            VerifyError::Expired => "expired",
            VerifyError::NotYetValid => "issued in the future",
        })
    }
}
impl std::error::Error for VerifyError {}

/// The two public keys of an identity or of the server.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKeys {
    pub ed25519: Vec<u8>,
    pub mldsa65: Vec<u8>,
}

impl fmt::Debug for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKeys({})", fingerprint(self))
    }
}

impl PublicKeys {
    pub fn from_base64(ed25519: &str, mldsa65: &str) -> Option<PublicKeys> {
        let k = PublicKeys {
            ed25519: B64.decode(ed25519).ok()?,
            mldsa65: B64.decode(mldsa65).ok()?,
        };
        (k.ed25519.len() == ED_PUBLIC && k.mldsa65.len() == ML_PUBLIC).then_some(k)
    }

    pub fn ed25519_base64(&self) -> String {
        B64.encode(&self.ed25519)
    }

    pub fn mldsa65_base64(&self) -> String {
        B64.encode(&self.mldsa65)
    }

    /// True only if **both** signatures verify.
    pub fn verify(&self, message: &[u8], ed: &[u8], ml: &[u8]) -> bool {
        let (Ok(ed_key), Ok(ml_key)) = (
            <[u8; ED_PUBLIC]>::try_from(self.ed25519.as_slice()),
            EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65.as_slice()),
        ) else {
            return false;
        };
        let (Ok(ed_sig), Ok(ml_bytes)) = (
            ed25519_dalek::Signature::from_slice(ed),
            EncodedSignature::<MlDsa65>::try_from(ml),
        ) else {
            return false;
        };
        let Some(ml_sig) = Signature::<MlDsa65>::decode(&ml_bytes) else {
            return false;
        };
        let classical = EdVerifying::from_bytes(&ed_key)
            .is_ok_and(|k| k.verify_strict(message, &ed_sig).is_ok());
        classical
            && VerifyingKey::<MlDsa65>::decode(&ml_key).verify_with_context(message, &[], &ml_sig)
    }
}

/// SHA-256 of the two public keys, hex. What is shown to people and pinned.
pub fn fingerprint(k: &PublicKeys) -> String {
    let mut h = Sha256::new();
    h.update(&k.ed25519);
    h.update(&k.mldsa65);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn key_id(k: &PublicKeys) -> String {
    fingerprint(k)[..16].to_owned()
}

fn signing_message(purpose: &str, body: &[u8]) -> Vec<u8> {
    let mut m = format!("{PROTOCOL}/{purpose}").into_bytes();
    m.push(0);
    m.extend_from_slice(body);
    m
}

/// A device's or service's private key: two 32-byte seeds. Wiped on drop; `Debug` shows only the fingerprint.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    ed: [u8; 32],
    ml: [u8; 32],
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", fingerprint(&self.public()))
    }
}

impl Identity {
    /// A new random identity.
    ///
    /// # Errors
    /// If the operating system gives no randomness.
    pub fn generate() -> std::io::Result<Identity> {
        let mut id = Identity {
            ed: [0; 32],
            ml: [0; 32],
        };
        getrandom::fill(&mut id.ed).map_err(|e| std::io::Error::other(e.to_string()))?;
        getrandom::fill(&mut id.ml).map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(id)
    }

    pub fn from_seeds(ed: [u8; 32], ml: [u8; 32]) -> Identity {
        Identity { ed, ml }
    }

    /// The seeds, for sealed storage only.
    pub fn seeds(&self) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&self.ed);
        out[32..].copy_from_slice(&self.ml);
        out
    }

    fn ml_key(&self) -> SigningKey<MlDsa65> {
        SigningKey::<MlDsa65>::from_seed(&Seed::from(self.ml))
    }

    pub fn public(&self) -> PublicKeys {
        let ml = self.ml_key();
        PublicKeys {
            ed25519: EdSigning::from_bytes(&self.ed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            mldsa65: ml.expanded_key().verifying_key().encode().to_vec(),
        }
    }

    /// Encode and sign one object. `tag` and `purpose` say what kind it is, so one cannot pass as another.
    pub(crate) fn sign_object(&self, tag: &str, purpose: &str, claims: &Value) -> String {
        let header = json!({ "suite": SUITE });
        let body = format!(
            "{tag}.{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let message = signing_message(purpose, body.as_bytes());
        let ed = EdSigning::from_bytes(&self.ed).sign(&message).to_bytes();
        let ml = self
            .ml_key()
            .expanded_key()
            .sign_deterministic(&message, &[])
            .map(|s| s.encode().to_vec())
            .unwrap_or_default();
        format!("{body}.{}.{}", B64.encode(ed), B64.encode(ml))
    }
}

struct Parsed<T> {
    kid: String,
    claims: T,
    message: Vec<u8>,
    ed: Vec<u8>,
    ml: Vec<u8>,
}

fn parse_signed<T: DeserializeOwned>(
    token: &str,
    tag: &str,
    purpose: &str,
) -> Result<Parsed<T>, VerifyError> {
    if token.len() > MAX_SIGNED {
        return Err(VerifyError::Malformed);
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 5 || parts[0] != tag {
        return Err(VerifyError::Malformed);
    }
    let decode = |s: &str| B64.decode(s).map_err(|_| VerifyError::Malformed);
    let header: Value =
        serde_json::from_slice(&decode(parts[1])?).map_err(|_| VerifyError::Malformed)?;
    if header["suite"] != SUITE {
        return Err(VerifyError::Suite);
    }
    let claims = serde_json::from_slice(&decode(parts[2])?).map_err(|_| VerifyError::Malformed)?;
    let (ed, ml) = (decode(parts[3])?, decode(parts[4])?);
    if ed.len() != ED_SIG || ml.len() != ML_SIG {
        return Err(VerifyError::Signature);
    }
    Ok(Parsed {
        kid: header["kid"].as_str().unwrap_or_default().to_owned(),
        claims,
        message: signing_message(purpose, parts[..3].join(".").as_bytes()),
        ed,
        ml,
    })
}

/// One signing key of the server, as `/.well-known/pevv-id` lists it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KeyEntry {
    pub kid: String,
    pub ed25519: String,
    pub mldsa65: String,
    pub created: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endorsement: Option<Endorsement>,
}

/// The older key's signature on a newer one.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Endorsement {
    pub kid: String,
    pub ed25519: String,
    pub mldsa65: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KeySet {
    pub protocol: String,
    pub issuer: String,
    pub keys: Vec<KeyEntry>,
}

fn endorsed_bytes(issuer: &str, k: &KeyEntry) -> Vec<u8> {
    let body = json!([issuer, k.kid, k.ed25519, k.mldsa65, k.created]).to_string();
    signing_message("keyset", body.as_bytes())
}

/// The keys of `set` that are pinned (by fingerprint) or chained from a pinned one, by key id. Empty if the server
/// does not hold a pinned key.
pub fn trusted_keys(set: &KeySet, issuer: &str, pins: &[String]) -> HashMap<String, PublicKeys> {
    let mut out: HashMap<String, PublicKeys> = HashMap::new();
    if set.protocol != PROTOCOL || set.issuer != issuer {
        return out;
    }
    let usable: Vec<(&KeyEntry, PublicKeys)> = set
        .keys
        .iter()
        .take(32)
        .filter_map(|k| {
            let public = PublicKeys::from_base64(&k.ed25519, &k.mldsa65)?;
            // The id is derived, never taken on trust: a key cannot pose under another's id.
            (key_id(&public) == k.kid).then_some((k, public))
        })
        .collect();
    for (k, public) in &usable {
        let print = fingerprint(public);
        if pins.iter().any(|p| p.eq_ignore_ascii_case(&print)) {
            out.insert(k.kid.clone(), public.clone());
        }
    }
    loop {
        let mut added = false;
        for (k, public) in &usable {
            let Some(e) = &k.endorsement else { continue };
            if out.contains_key(&k.kid) {
                continue;
            }
            let Some(signer) = out.get(&e.kid) else {
                continue;
            };
            let (Ok(ed), Ok(ml)) = (B64.decode(&e.ed25519), B64.decode(&e.mldsa65)) else {
                continue;
            };
            if signer.verify(&endorsed_bytes(issuer, k), &ed, &ml) {
                out.insert(k.kid.clone(), public.clone());
                added = true;
            }
        }
        if !added {
            return out;
        }
    }
}

/// The claims of an access token. Key your own records on `(iss, sub)`, never on `name`.
#[derive(Debug, Clone, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub name: String,
    pub aud: String,
    pub scope: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    pub kind: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub orgs: Vec<Value>,
}

impl AccessClaims {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|s| s == scope)
    }
}

/// Verify a `pv1` access token offline, as a resource server does.
///
/// # Errors
/// Anything that means the token must be refused.
pub fn verify_access_token(
    token: &str,
    keys: &HashMap<String, PublicKeys>,
    issuer: &str,
    audience: &str,
    now: u64,
) -> Result<AccessClaims, VerifyError> {
    let p: Parsed<AccessClaims> = parse_signed(token, "pv1", "token")?;
    let key = keys.get(&p.kid).ok_or(VerifyError::UnknownKey)?;
    if !key.verify(&p.message, &p.ed, &p.ml) {
        return Err(VerifyError::Signature);
    }
    let c = p.claims;
    if c.iss != issuer {
        return Err(VerifyError::Issuer);
    }
    if c.aud != audience {
        return Err(VerifyError::Audience);
    }
    if c.exp + SKEW <= now {
        return Err(VerifyError::Expired);
    }
    if c.iat > now + SKEW {
        return Err(VerifyError::NotYetValid);
    }
    Ok(c)
}
