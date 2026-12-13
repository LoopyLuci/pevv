// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! Requests to a PEVV ID server.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use rustls::crypto::aws_lc_rs;
use serde_json::{json, Value};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::signed::{Identity, KeySet};

const ASSERTION_SECONDS: u64 = 60;
const GRANT_ASSERTION: &str = "urn:pevv:grant-type:assertion";
const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const MAX_REPLY: u64 = 1 << 20;

#[derive(Debug)]
pub enum Error {
    /// The server address is not acceptable (plain HTTP beyond this machine, a path, credentials in it).
    Address(String),
    /// The server could not be reached, or TLS failed.
    Transport(String),
    /// The server refused. `code` is the machine-readable part.
    Refused {
        status: u16,
        code: String,
        message: String,
    },
    /// The answer was not what the protocol says.
    Protocol(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Address(m) | Error::Protocol(m) => f.write_str(m),
            Error::Transport(m) => write!(f, "cannot reach the identity server: {m}"),
            Error::Refused { code, message, .. } => write!(f, "{message} ({code})"),
        }
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Refused { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// How to connect.
#[derive(Debug, Clone, Default)]
pub struct ClientOptions {
    /// Trust these certificates (PEM) instead of the operating system's, for a private CA.
    pub ca_pem: Option<Vec<u8>>,
    /// Offer classical key exchange too. By default only X25519MLKEM768 is offered, so nothing can be downgraded.
    pub allow_classical_tls: bool,
}

pub struct Client {
    issuer: String,
    agent: ureq::Agent,
}

/// What to ask for when enrolling.
#[derive(Debug, Clone)]
pub struct EnrolmentRequest<'a> {
    pub name: &'a str,
    pub audience: &'a str,
    pub scope: &'a str,
    /// The loopback port that will receive the activation code; `None` for a code the user types.
    pub port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct Enrolment {
    pub device_code: String,
    pub user_code: Option<String>,
    pub approve_uri: Option<String>,
    pub verification_uri: String,
    pub interval: u64,
    pub expires_in: u64,
}

pub struct Tokens {
    /// Present when this request completed an enrolment.
    pub device_id: Option<String>,
    pub access_token: String,
    pub expires_in: u64,
    pub scope: String,
    pub name: String,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tokens {{ access_token: ***, scope: {:?} }}", self.scope)
    }
}

/// `https`, or plain HTTP to this machine; an origin only.
pub(crate) fn normal_issuer(url: &str) -> Result<String> {
    let url = url.trim_end_matches('/');
    let bad = || Error::Address(format!("not a server address: {url}"));
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ', '\r', '\n']) {
        return Err(bad());
    }
    let host = if let Some(v6) = rest.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        rest.split(':').next().unwrap_or_default()
    };
    let local = matches!(host, "localhost" | "127.0.0.1" | "::1");
    match scheme {
        "https" => Ok(url.to_owned()),
        "http" if local => Ok(url.to_owned()),
        _ => Err(Error::Address(
            "a PEVV ID server is reached over https (plain http only on this machine)".into(),
        )),
    }
}

impl Client {
    /// # Errors
    /// If the address or the certificate file is not acceptable.
    pub fn new(issuer: &str, options: &ClientOptions) -> Result<Client> {
        let issuer = normal_issuer(issuer)?;
        let mut provider = aws_lc_rs::default_provider();
        if !options.allow_classical_tls {
            provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        }
        let roots = match &options.ca_pem {
            Some(pem) => {
                let cert = Certificate::from_pem(pem)
                    .map_err(|_| Error::Address("the CA file is not a PEM certificate".into()))?;
                RootCerts::Specific(Arc::new(vec![cert]))
            }
            None => RootCerts::PlatformVerifier,
        };
        let tls = TlsConfig::builder()
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .build()
            .new_agent();
        Ok(Client { issuer, agent })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn read(
        &self,
        response: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Value> {
        let mut response = response.map_err(|e| Error::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(MAX_REPLY)
            .read_to_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let body: Value = serde_json::from_str(&text)
            .map_err(|_| Error::Protocol(format!("the server answered {status} without JSON")))?;
        if !(200..300).contains(&status) {
            let text = |k: &str| body[k].as_str().map(str::to_owned);
            return Err(Error::Refused {
                status,
                code: text("error").unwrap_or_else(|| "error".into()),
                message: text("error_description")
                    .or_else(|| text("message"))
                    .unwrap_or_else(|| format!("status {status}")),
            });
        }
        Ok(body)
    }

    fn form(&self, path: &str, fields: &[(&str, &str)]) -> Result<Value> {
        let url = format!("{}{path}", self.issuer);
        self.read(self.agent.post(&url).send_form(fields.iter().copied()))
    }

    /// The server's published signing keys. Check them with [`crate::trusted_keys`] before use.
    ///
    /// # Errors
    /// If the server cannot be reached or does not answer with a key set.
    pub fn key_set(&self) -> Result<KeySet> {
        let url = format!("{}/.well-known/pevv-id", self.issuer);
        let body = self.read(self.agent.get(&url).call())?;
        serde_json::from_value(body).map_err(|_| Error::Protocol("not a key set".into()))
    }

    fn nonce() -> Result<String> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|_| Error::Protocol("no randomness".into()))?;
        Ok(B64.encode(b))
    }

    /// Ask to enrol `identity`. A signed-in user then approves it in a browser.
    ///
    /// # Errors
    /// If the server refuses the request.
    pub fn start_enrolment(
        &self,
        identity: &Identity,
        r: &EnrolmentRequest<'_>,
    ) -> Result<Enrolment> {
        let public = identity.public();
        let mut claims = json!({
            "issuer": self.issuer, "name": r.name, "ed25519": public.ed25519_base64(), "mldsa65": public.mldsa65_base64(),
            "audience": r.audience, "scope": r.scope, "iat": crate::now(), "nonce": Self::nonce()?,
        });
        if let Some(port) = r.port {
            claims["port"] = json!(port);
        }
        let request = identity.sign_object("pe1", "enrol", &claims);
        let body = self.form("/oauth/device_authorization", &[("request", &request)])?;
        let text = |k: &str| body[k].as_str().map(str::to_owned);
        Ok(Enrolment {
            device_code: text("device_code")
                .ok_or_else(|| Error::Protocol("no device code".into()))?,
            user_code: text("user_code"),
            approve_uri: text("approve_uri"),
            verification_uri: text("verification_uri").unwrap_or_default(),
            interval: body["interval"].as_u64().unwrap_or(5).clamp(1, 60),
            expires_in: body["expires_in"].as_u64().unwrap_or(600),
        })
    }

    /// A signed statement, good for a minute and for one use.
    ///
    /// # Errors
    /// If the operating system gives no randomness.
    pub fn assertion(
        &self,
        identity: &Identity,
        subject: &str,
        resource: &str,
        scope: &str,
    ) -> Result<String> {
        let iat = crate::now();
        let claims = json!({
            "iss": subject, "sub": subject, "aud": format!("{}/oauth/token", self.issuer), "resource": resource, "scope": scope,
            "iat": iat, "exp": iat + ASSERTION_SECONDS, "jti": Self::nonce()?,
        });
        Ok(identity.sign_object("pa1", "assertion", &claims))
    }

    fn tokens(body: &Value) -> Result<Tokens> {
        let text = |k: &str| body[k].as_str().map(str::to_owned);
        Ok(Tokens {
            device_id: text("device_id"),
            access_token: text("access_token")
                .ok_or_else(|| Error::Protocol("no access token".into()))?,
            expires_in: body["expires_in"].as_u64().unwrap_or(0),
            scope: text("scope").unwrap_or_default(),
            name: text("name").unwrap_or_default(),
        })
    }

    /// Collect an approved enrolment. Fails with code `authorization_pending` until then.
    ///
    /// # Errors
    /// If it is not approved (yet), expired, or the activation code is wrong.
    pub fn collect(
        &self,
        identity: &Identity,
        device_code: &str,
        resource: &str,
        activation: Option<&str>,
    ) -> Result<Tokens> {
        // Before there is a device id, the key speaks for itself.
        let assertion = self.assertion(
            identity,
            &crate::fingerprint(&identity.public()),
            resource,
            "",
        )?;
        let mut fields = vec![
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", device_code),
            ("assertion", assertion.as_str()),
        ];
        if let Some(a) = activation {
            fields.push(("activation", a));
        }
        Self::tokens(&self.form("/oauth/token", &fields)?)
    }

    /// An access token for an enrolled device or a registered service.
    ///
    /// # Errors
    /// If the server refuses (revoked, expired, wrong audience).
    pub fn token(
        &self,
        identity: &Identity,
        subject: &str,
        resource: &str,
        scope: &str,
    ) -> Result<Tokens> {
        let assertion = self.assertion(identity, subject, resource, scope)?;
        Self::tokens(&self.form(
            "/oauth/token",
            &[("grant_type", GRANT_ASSERTION), ("assertion", &assertion)],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::normal_issuer;

    #[test]
    fn plain_http_only_on_this_machine() {
        for ok in [
            "https://id.example.test",
            "https://id.example.test:8443/",
            "http://localhost:8470",
            "http://127.0.0.1:1",
            "http://[::1]:80",
        ] {
            assert!(normal_issuer(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://id.example.test",
            "http://localhost.evil.test",
            "http://127.0.0.1.evil.test",
            "https://a@b.test",
            "https://b.test/path",
            "ftp://x",
            "id.example.test",
            "https://",
            "http://[::2]:1",
        ] {
            assert!(normal_issuer(bad).is_err(), "{bad}");
        }
    }
}
