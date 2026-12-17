// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! Client for `pevv-headless serve` (protocol `pevv-headless/1`, docs/INTEGRATION.md).
//!
//! It starts the Node program as a child process, speaks one JSON line per request over its stdin/stdout, and hands
//! values back as [`Secret`]: a string that never appears in `Debug`/`Display` output and is wiped when dropped. It
//! does no cryptography; the vault file is opened and decrypted by the PEVV engine in the child.
//!
//! Dependencies are `serde_json` and `zeroize` only, so the file can be vendored as a module (`mod pevv_client;`)
//! into a project that does not want a new path dependency.
//!
//! ```ignore
//! use pevv_client::{Config, Pevv, Selection, Unlock};
//! let cfg = Config::new("pevv-headless.mjs", "/etc/app/service.pevv.json", Unlock::KeyFile("/etc/app/service.pevvkey".into()));
//! let mut pevv = Pevv::start(&cfg)?;
//! let vars = pevv.env(&Selection::envs(["prod"]))?;   // BTreeMap<String, Secret>
//! # Ok::<(), pevv_client::Error>(())
//! ```
//!
//! One `Pevv` talks to one child, one request at a time. The call blocks until the child answers; a child that hangs
//! is killed by [`Pevv::drop`] when the client is dropped, so run the client on a thread you can abandon or give the
//! calling side its own timeout.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};
use zeroize::Zeroize;

/// The protocol this client speaks.
pub const PROTOCOL: &str = "pevv-headless/1";

/// A secret value. `Debug` and `Display` print `***`; the memory is wiped on drop. Use [`Secret::expose`] to read it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(value.into())
    }
    /// The value. Do not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}
impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// What went wrong. `Remote` is an error answered by the vault program; its `code` is one of `bad-request`, `not-found`,
/// `ambiguous`, `locked`, `read-only`, `wrong-credentials`, `bad-vault`, `conflict`, `io`. Messages never contain values.
#[derive(Debug)]
pub enum Error {
    /// The child could not be started (is Node installed? is the program path right?).
    Spawn(String),
    /// The child closed its pipes or sent something that is not the protocol.
    Protocol(String),
    Remote {
        code: String,
        message: String,
    },
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Spawn(m) => write!(f, "could not start pevv-headless: {m}"),
            Error::Protocol(m) => write!(f, "pevv-headless protocol error: {m}"),
            Error::Remote { code, message } => write!(f, "pevv vault: {message} ({code})"),
        }
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The vault program's error code, if it answered with one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Remote { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// How the child unlocks the vault. A key file is the way for a machine with no person (`provision` makes one for a
/// scoped service vault); the password is passed in the child's environment, which other programs of the same user can
/// read on some systems, so prefer a key file.
#[derive(Clone)]
pub enum Unlock {
    KeyFile(PathBuf),
    PasswordEnv { var: String, value: Secret },
}

#[derive(Clone)]
pub struct Config {
    /// The built program, `pevv-headless.mjs` (run with `node`), or any executable that speaks the protocol.
    pub program: PathBuf,
    /// `node` by default; set to `None` to run `program` directly.
    pub node: Option<PathBuf>,
    pub vault: PathBuf,
    pub unlock: Unlock,
    /// Allow `set`. Off by default.
    pub writable: bool,
}

impl Config {
    pub fn new(program: impl Into<PathBuf>, vault: impl Into<PathBuf>, unlock: Unlock) -> Config {
        Config {
            program: program.into(),
            node: Some(PathBuf::from("node")),
            vault: vault.into(),
            unlock,
            writable: false,
        }
    }
}

/// Which variables to ask for: projects, then environments, merged in order (a later one wins a clash), and optionally
/// only some names. With nothing set it is the vault's active environment.
#[derive(Clone, Default, Debug)]
pub struct Selection {
    pub projects: Vec<String>,
    pub envs: Vec<String>,
    pub only: Vec<String>,
}
impl Selection {
    pub fn envs<I: IntoIterator<Item = S>, S: Into<String>>(envs: I) -> Selection {
        Selection {
            envs: envs.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }
    pub fn projects<I: IntoIterator<Item = S>, S: Into<String>>(projects: I) -> Selection {
        Selection {
            projects: projects.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }
    pub fn only<I: IntoIterator<Item = S>, S: Into<String>>(mut self, names: I) -> Selection {
        self.only = names.into_iter().map(Into::into).collect();
        self
    }
    fn fields(&self, v: &mut serde_json::Map<String, Value>) {
        if !self.projects.is_empty() {
            v.insert("projects".into(), json!(self.projects));
        }
        if !self.envs.is_empty() {
            v.insert("envs".into(), json!(self.envs));
        }
        if !self.only.is_empty() {
            v.insert("only".into(), json!(self.only));
        }
    }
}

/// What `hello` and `status` answer. No values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub vault: String,
    pub rev: u64,
    pub entries: u64,
    pub environments: Vec<String>,
    pub active_env: String,
    pub writable: bool,
}

pub struct Pevv {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Pevv {
    /// Start the child, unlock the vault and check the protocol. Fails with `Remote { code: "wrong-credentials" }` if
    /// the key does not open the vault.
    pub fn start(cfg: &Config) -> Result<Pevv> {
        let mut cmd = match &cfg.node {
            Some(node) => {
                let mut c = Command::new(node);
                c.arg(&cfg.program);
                c
            }
            None => Command::new(&cfg.program),
        };
        cmd.arg("serve").arg("--vault").arg(&cfg.vault);
        match &cfg.unlock {
            Unlock::KeyFile(p) => {
                cmd.arg("--key-file").arg(p);
            }
            Unlock::PasswordEnv { var, value } => {
                cmd.arg("--password-env").arg(var);
                cmd.env(var, value.expose());
            }
        }
        if cfg.writable {
            cmd.arg("--writable");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| Error::Spawn(e.kind().to_string()))?;
        let stdin = child.stdin.take();
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| Error::Spawn("no stdout".into()))?,
        );
        let mut p = Pevv {
            child,
            stdin,
            stdout,
            next: 1,
        };
        let hello = p.call(json!({ "op": "hello" }))?;
        if hello.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
            return Err(Error::Protocol("unexpected protocol version".into()));
        }
        Ok(p)
    }

    fn call(&mut self, mut req: Value) -> Result<Value> {
        let id = self.next;
        self.next += 1;
        req["id"] = json!(id);
        let mut line = serde_json::to_string(&req).map_err(|e| Error::Protocol(e.to_string()))?;
        line.push('\n');
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| Error::Protocol("closed".into()))?;
        let sent = stdin.write_all(line.as_bytes()).and_then(|_| stdin.flush());
        line.zeroize();
        sent.map_err(|_| self.gone())?;
        let mut reply = String::new();
        let n = self.stdout.read_line(&mut reply).map_err(|_| self.gone())?;
        if n == 0 {
            return Err(self.gone());
        }
        let parsed = serde_json::from_str::<Value>(&reply);
        reply.zeroize();
        let res = parsed.map_err(|_| Error::Protocol("reply is not JSON".into()))?;
        if res.get("id") != Some(&json!(id)) {
            return Err(Error::Protocol("reply does not match the request".into()));
        }
        if res.get("ok") == Some(&Value::Bool(true)) {
            return Ok(res);
        }
        let e = res.get("error");
        let text = |k: &str| {
            e.and_then(|e| e.get(k))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        Err(Error::Remote {
            code: text("code"),
            message: text("message"),
        })
    }

    fn gone(&mut self) -> Error {
        let _ = self.child.try_wait();
        Error::Protocol("the vault program stopped".into())
    }

    pub fn status(&mut self) -> Result<Status> {
        let r = self.call(json!({ "op": "status" }))?;
        let strings = |k: &str| {
            r.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Status {
            vault: r["vault"].as_str().unwrap_or("").to_string(),
            rev: r["rev"].as_u64().unwrap_or(0),
            entries: r["entries"].as_u64().unwrap_or(0),
            environments: strings("environments"),
            active_env: r["activeEnv"].as_str().unwrap_or("").to_string(),
            writable: r["writable"].as_bool().unwrap_or(false),
        })
    }

    /// The names (no values) a selection would hand out.
    pub fn names(&mut self, sel: &Selection) -> Result<Vec<String>> {
        let mut req = serde_json::Map::new();
        req.insert("op".into(), json!("names"));
        sel.fields(&mut req);
        let r = self.call(Value::Object(req))?;
        Ok(r["names"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The variables of a selection, merged like `pevv run`.
    pub fn env(&mut self, sel: &Selection) -> Result<BTreeMap<String, Secret>> {
        let mut req = serde_json::Map::new();
        req.insert("op".into(), json!("env"));
        sel.fields(&mut req);
        let mut r = self.call(Value::Object(req))?;
        let mut out = BTreeMap::new();
        if let Some(Value::Object(vars)) = r.get_mut("vars") {
            for (k, v) in std::mem::take(vars) {
                if let Value::String(s) = v {
                    out.insert(k, Secret::new(s));
                }
            }
        }
        Ok(out)
    }

    /// One value: `env:prod/NAME`, `env:NAME` (active environment) or `item:Title#field`.
    pub fn get(&mut self, reference: &str) -> Result<Secret> {
        let r = self.call(json!({ "op": "get", "ref": reference }))?;
        Ok(Secret::new(r["value"].as_str().unwrap_or("")))
    }

    /// Create or update a value. The client must have been started with `writable: true`. Returns the new revision.
    pub fn set(&mut self, reference: &str, value: &Secret) -> Result<u64> {
        let r = self.call(json!({ "op": "set", "ref": reference, "value": value.expose() }))?;
        Ok(r["rev"].as_u64().unwrap_or(0))
    }

    /// Lock the vault and wait for the child to exit.
    pub fn close(mut self) -> Result<()> {
        let _ = self.call(json!({ "op": "lock" }));
        self.stdin = None;
        let _ = self.child.wait();
        Ok(())
    }
}

impl Drop for Pevv {
    fn drop(&mut self) {
        self.stdin = None;
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_never_prints() {
        let s = Secret::new("test-value-123");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(s.expose(), "test-value-123");
        let mut m = BTreeMap::new();
        m.insert("K".to_string(), s);
        assert!(!format!("{m:?}").contains("test-value"));
    }

    #[test]
    fn a_missing_program_is_a_spawn_error_naming_no_path_or_secret() {
        let cfg = Config {
            node: Some(PathBuf::from("definitely-not-node-xyz")),
            ..Config::new(
                "x.mjs",
                "v.json",
                Unlock::PasswordEnv {
                    var: "P".into(),
                    value: Secret::new("test-pw"),
                },
            )
        };
        match Pevv::start(&cfg) {
            Err(e @ Error::Spawn(_)) => assert!(!e.to_string().contains("test-pw")),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("started"),
        }
    }

    #[test]
    fn selection_builds_only_what_was_named() {
        let mut m = serde_json::Map::new();
        Selection::projects(["api"]).only(["A"]).fields(&mut m);
        assert_eq!(
            Value::Object(m),
            json!({ "projects": ["api"], "only": ["A"] })
        );
    }
}
