// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! `git-credential-pevv`: git's credential protocol, answered with a fresh short-lived PEVV ID token.
//!
//! Enrol a machine once with `git-credential-pevv login`; after that `git push` asks nothing. For a configured host it
//! never lets git fall back to a password prompt: if no token can be had it answers `quit=1` and says why.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use pevv_id::{
    store, trusted_keys, verify_access_token, Client, ClientOptions, EnrolmentRequest, Error,
    Identity, KeySet,
};

const DEFAULT_SCOPE: &str = "repo:read repo:write";

const USAGE: &str = "git-credential-pevv: sign git in with PEVV ID, without a password prompt.

  git-credential-pevv login GIT_URL --issuer ID_URL [--pin FINGERPRINT] [--scope \"repo:read repo:write\"]
                            [--audience URL] [--name NAME] [--code] [--no-browser] [--ca FILE] [--allow-classical-tls]
  git-credential-pevv status
  git-credential-pevv logout GIT_URL
  git-credential-pevv get|store|erase        (called by git)

GIT_URL is the Git server, e.g. https://git.example.com. --code is for a machine without a browser.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.first().copied() {
        Some("get") => get(),
        // git offers to remember or forget what it was given; the device key is neither git's to keep nor to delete.
        Some("store" | "erase") => {
            let _ = std::io::copy(&mut std::io::stdin().take(65_536), &mut std::io::sink());
            Ok(())
        }
        Some("capability") => {
            println!("version 0\ncapability authtype");
            Ok(())
        }
        Some("login") => login(&words[1..]),
        Some("status") => status(),
        Some("logout") => logout(&words[1..]),
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            return if words.is_empty() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
        }
        // git may call operations this helper does not know.
        Some(_) => Ok(()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("git-credential-pevv: {message}");
            ExitCode::FAILURE
        }
    }
}

/// What git said on standard input.
#[derive(Default)]
struct Asked {
    protocol: String,
    host: String,
    authtype: bool,
}

fn read_request(input: impl BufRead) -> Result<Asked, String> {
    let mut asked = Asked::default();
    // Split on the newline only: `lines()` would quietly drop a carriage return before we could refuse it.
    for line in input.split(b'\n') {
        let line = String::from_utf8(line.map_err(|_| "cannot read what git sent")?)
            .map_err(|_| "git sent something that is not text")?;
        if line.is_empty() {
            break;
        }
        // A carriage return or NUL inside a value is how one host is made to look like another.
        if line.contains(['\r', '\0']) {
            return Err("refusing input with control characters".into());
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err("git sent a line without a value".into());
        };
        match key {
            "protocol" => value.clone_into(&mut asked.protocol),
            "host" => value.clone_into(&mut asked.host),
            "capability[]" if value == "authtype" => asked.authtype = true,
            _ => {}
        }
    }
    Ok(asked)
}

fn options(ca: Option<&Path>, allow_classical_tls: bool) -> Result<ClientOptions, String> {
    let ca_pem = match ca {
        Some(path) => {
            Some(std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?)
        }
        None => None,
    };
    Ok(ClientOptions {
        ca_pem,
        allow_classical_tls,
    })
}

/// A token for this entry, checked against the pinned server key before git gets it.
fn fresh_token(entry: &store::Entry) -> Result<(String, String, u64), String> {
    let identity = entry
        .identity()
        .map_err(|e| format!("cannot open the device key: {e}"))?;
    let client = Client::new(
        &entry.issuer,
        &options(entry.ca.as_deref(), entry.allow_classical_tls)?,
    )
    .map_err(|e| e.to_string())?;
    let tokens = client.token(&identity, &entry.device_id, &entry.audience, "").map_err(|e| match e.code() {
        Some("invalid_grant") => format!("{e}. This machine may have been revoked or idle too long; run \"git-credential-pevv login\" again."),
        _ => e.to_string(),
    })?;
    let keys = trusted_keys(
        &client.key_set().map_err(|e| e.to_string())?,
        client.issuer(),
        std::slice::from_ref(&entry.pin),
    );
    if keys.is_empty() {
        return Err("the identity server no longer holds the pinned key; refusing".into());
    }
    let claims = verify_access_token(
        &tokens.access_token,
        &keys,
        client.issuer(),
        &entry.audience,
        pevv_id::now(),
    )
    .map_err(|e| format!("the server sent a token that is not to be trusted: {e}"))?;
    Ok((tokens.access_token, claims.name, claims.exp))
}

fn get() -> Result<(), String> {
    let out = std::io::stdout();
    let mut out = out.lock();
    let asked = match read_request(BufReader::new(std::io::stdin().take(65_536))) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(out, "quit=1");
            return Err(e);
        }
    };
    let dir = store::home().map_err(|e| e.to_string())?;
    // Not a host this machine was enrolled for: say nothing, so another helper can.
    let entry = match store::load(&dir, &asked.protocol, &asked.host) {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(()),
        Err(e) => {
            let _ = writeln!(out, "quit=1");
            return Err(e.to_string());
        }
    };
    match fresh_token(&entry) {
        Ok((token, name, expires)) => {
            let expiry = expires.saturating_sub(30);
            let text = if asked.authtype {
                format!("capability[]=authtype\nauthtype=Bearer\ncredential={token}\nephemeral=1\npassword_expiry_utc={expiry}\n")
            } else {
                format!("username={name}\npassword={token}\npassword_expiry_utc={expiry}\n")
            };
            out.write_all(text.as_bytes()).map_err(|e| e.to_string())
        }
        Err(message) => {
            let _ = writeln!(out, "quit=1");
            Err(message)
        }
    }
}

struct Args<'a> {
    positional: Vec<&'a str>,
    values: BTreeMap<&'a str, &'a str>,
    flags: Vec<&'a str>,
}

fn parse<'a>(words: &[&'a str], values: &[&str], flags: &[&str]) -> Result<Args<'a>, String> {
    let mut args = Args {
        positional: Vec::new(),
        values: BTreeMap::new(),
        flags: Vec::new(),
    };
    let mut it = words.iter().copied();
    while let Some(w) = it.next() {
        match w.strip_prefix("--") {
            Some(name) if values.contains(&name) => {
                let v = it.next().ok_or_else(|| format!("{w} needs a value"))?;
                args.values.insert(name, v);
            }
            Some(name) if flags.contains(&name) => args.flags.push(name),
            Some(_) => return Err(format!("unknown option {w}")),
            None => args.positional.push(w),
        }
    }
    Ok(args)
}

/// `https://host[:port][/...]` into scheme and host.
fn git_target(url: &str) -> Result<(String, String), String> {
    let bad = || format!("not a Git server address: {url}");
    let (protocol, rest) = url.split_once("://").ok_or_else(bad)?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() || host.contains(['@', ' ', '?', '#', '\r', '\n']) {
        return Err(bad());
    }
    let name = host.strip_prefix('[').map_or_else(
        || host.split(':').next().unwrap_or_default(),
        |v6| v6.split(']').next().unwrap_or_default(),
    );
    if !(protocol == "https"
        || (protocol == "http" && matches!(name, "localhost" | "127.0.0.1" | "::1")))
    {
        return Err("tokens are only sent over https (plain http only on this machine)".into());
    }
    Ok((protocol.to_owned(), store::normal_host(protocol, host)))
}

fn open_browser(url: &str) {
    // The address is one argument to a program, never a shell command line.
    let mut command = if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32.exe");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    let _ = command
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Wait for the approval page to send the browser back with the activation code.
fn wait_for_activation(listener: &TcpListener, limit: Duration) -> Result<String, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let until = Instant::now() + limit;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut line = String::new();
                if BufReader::new((&stream).take(4096))
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                let path = line.split(' ').nth(1).unwrap_or_default();
                let answer = path
                    .strip_prefix("/pevv-callback?")
                    .and_then(|q| q.split('&').find_map(|p| p.split_once('=')));
                let page = match answer {
                    Some(("activation", _)) => {
                        "Approved. You can close this tab and go back to the terminal."
                    }
                    Some(("error", _)) => "Refused. You can close this tab.",
                    _ => "",
                };
                let status = if page.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{page}", page.len());
                match answer {
                    Some(("activation", code))
                        if code.len() <= 100
                            && code
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
                    {
                        return Ok(code.to_owned())
                    }
                    Some(("error", _)) => {
                        return Err("the request was refused in the browser".into())
                    }
                    _ => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e.to_string()),
        }
        if Instant::now() >= until {
            return Err("nobody approved the request in time".into());
        }
    }
}

/// The server's first key when no pin was given (trust on first use), after checking the chain.
fn pin_from(set: &KeySet, issuer: &str, given: Option<&str>) -> Result<String, String> {
    let pin = match given {
        Some(p) => p.to_ascii_lowercase(),
        None => {
            let first = set
                .keys
                .iter()
                .find(|k| k.endorsement.is_none())
                .ok_or("the server publishes no key")?;
            let keys = pevv_id::PublicKeys::from_base64(&first.ed25519, &first.mldsa65)
                .ok_or("the server publishes a damaged key")?;
            pevv_id::fingerprint(&keys)
        }
    };
    if trusted_keys(set, issuer, std::slice::from_ref(&pin)).is_empty() {
        return Err("the server does not hold the key with that fingerprint; not enrolling".into());
    }
    Ok(pin)
}

fn machine_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "this machine".into());
    raw.chars()
        .filter(|c| c.is_alphanumeric() || " ._-".contains(*c))
        .take(64)
        .collect()
}

fn login(words: &[&str]) -> Result<(), String> {
    let args = parse(
        words,
        &["issuer", "pin", "scope", "audience", "name", "ca"],
        &["code", "no-browser", "allow-classical-tls"],
    )?;
    let [url] = args.positional[..] else {
        return Err("give the Git server address; see --help".into());
    };
    let (protocol, host) = git_target(url)?;
    let issuer = *args.values.get("issuer").ok_or("--issuer is required")?;
    let audience = args
        .values
        .get("audience")
        .map_or_else(|| format!("{protocol}://{host}"), |a| (*a).to_owned());
    let scope = args.values.get("scope").copied().unwrap_or(DEFAULT_SCOPE);
    let name = args
        .values
        .get("name")
        .map_or_else(machine_name, |n| (*n).to_owned());
    let ca = match args.values.get("ca") {
        Some(p) => Some(std::path::absolute(p).map_err(|e| e.to_string())?),
        None => None,
    };
    let classical = args.flags.contains(&"allow-classical-tls");
    let client =
        Client::new(issuer, &options(ca.as_deref(), classical)?).map_err(|e| e.to_string())?;
    let pin = pin_from(
        &client.key_set().map_err(|e| e.to_string())?,
        client.issuer(),
        args.values.get("pin").copied(),
    )?;
    println!(
        "Identity server {}\nServer key fingerprint: {pin}",
        client.issuer()
    );
    if !args.values.contains_key("pin") {
        println!("Compare it with the output of \"pevv-id fingerprint\" on the server.");
    }

    let identity = Identity::generate().map_err(|e| e.to_string())?;
    let listener = if args.flags.contains(&"code") {
        None
    } else {
        Some(
            TcpListener::bind(("127.0.0.1", 0))
                .map_err(|e| format!("cannot listen on this machine: {e}"))?,
        )
    };
    let port = listener
        .as_ref()
        .map(|l| l.local_addr().map(|a| a.port()))
        .transpose()
        .map_err(|e| e.to_string())?;
    let enrolment = client
        .start_enrolment(
            &identity,
            &EnrolmentRequest {
                name: &name,
                audience: &audience,
                scope,
                port,
            },
        )
        .map_err(|e| e.to_string())?;
    println!(
        "This machine's key: {}",
        pevv_id::fingerprint(&identity.public())
    );

    let limit = Duration::from_secs(enrolment.expires_in.min(900));
    let tokens = if let Some(listener) = listener {
        let approve = enrolment
            .approve_uri
            .as_deref()
            .ok_or("the server gave no approval address")?;
        // The page to open must be on the server that was asked.
        if !approve.starts_with(&format!("{}/", client.issuer())) {
            return Err("the server gave an approval address elsewhere; not opening it".into());
        }
        println!("Approve this machine in your browser:\n  {approve}");
        let _ = std::io::stdout().flush();
        if !args.flags.contains(&"no-browser") {
            open_browser(approve);
        }
        let activation = wait_for_activation(&listener, limit)?;
        client
            .collect(
                &identity,
                &enrolment.device_code,
                &audience,
                Some(&activation),
            )
            .map_err(|e| e.to_string())?
    } else {
        let code = enrolment
            .user_code
            .as_deref()
            .ok_or("the server gave no code")?;
        println!(
            "Open {} and type this code: {code}",
            enrolment.verification_uri
        );
        let _ = std::io::stdout().flush();
        let until = Instant::now() + limit;
        let mut wait = enrolment.interval;
        loop {
            std::thread::sleep(Duration::from_secs(wait));
            match client.collect(&identity, &enrolment.device_code, &audience, None) {
                Ok(t) => break t,
                Err(Error::Refused { code, .. })
                    if code == "authorization_pending" && Instant::now() < until => {}
                Err(Error::Refused { code, .. })
                    if code == "slow_down" && Instant::now() < until =>
                {
                    wait += 2
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    };

    let device = tokens
        .device_id
        .ok_or("the server did not name the device")?;
    let mut entry = store::Entry::new(
        &protocol,
        &host,
        client.issuer(),
        &audience,
        &tokens.scope,
        &pin,
        &device,
        &name,
    );
    entry.ca = ca;
    entry.allow_classical_tls = classical;
    let dir = store::home().map_err(|e| e.to_string())?;
    store::save(&dir, &mut entry, &identity)
        .map_err(|e| format!("cannot save the device key: {e}"))?;

    let helper = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("git-credential-pevv"));
    let helper = helper.display().to_string().replace('\\', "/");
    println!(
        "Enrolled as {} for {protocol}://{host}.\n\nTell git to use this helper, and only this one, for that server:\n\n  \
         git config --global --replace-all credential.{protocol}://{host}.helper \"\"\n  \
         git config --global --add credential.{protocol}://{host}.helper \"!'{helper}'\"",
        tokens.name
    );
    Ok(())
}

fn status() -> Result<(), String> {
    let dir = store::home().map_err(|e| e.to_string())?;
    let entries = store::all(&dir).map_err(|e| e.to_string())?;
    if entries.is_empty() {
        println!("Not enrolled anywhere ({}).", dir.display());
    }
    for e in entries {
        println!(
            "{}://{}  via {}  as device \"{}\"  scopes: {}",
            e.protocol, e.host, e.issuer, e.name, e.scope
        );
    }
    Ok(())
}

fn logout(words: &[&str]) -> Result<(), String> {
    let args = parse(words, &[], &[])?;
    let [url] = args.positional[..] else {
        return Err("give the Git server address".into());
    };
    let (protocol, host) = git_target(url)?;
    let dir = store::home().map_err(|e| e.to_string())?;
    if store::remove(&dir, &protocol, &host).map_err(|e| e.to_string())? {
        println!(
            "The device key was deleted. Revoke the device on the identity server's page too."
        );
    } else {
        println!("This machine was not enrolled for {protocol}://{host}.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_git_sends_and_refuses_control_characters() {
        let asked = read_request(&b"capability[]=authtype\nprotocol=https\nhost=git.example.test\n\nhost=evil.test\n"[..]).unwrap();
        assert_eq!(
            (asked.protocol.as_str(), asked.host.as_str(), asked.authtype),
            ("https", "git.example.test", true)
        );
        assert!(read_request(&b"protocol=https\nhost=git.example.test\r\n"[..]).is_err());
        assert!(read_request(&b"host=a\0b\n"[..]).is_err());
        assert!(read_request(&b"nonsense\n"[..]).is_err());
    }

    #[test]
    fn a_git_address_is_https_or_this_machine() {
        assert_eq!(
            git_target("https://Git.Example.test:443/o/r.git").unwrap(),
            ("https".into(), "git.example.test".into())
        );
        assert_eq!(
            git_target("http://localhost:3000").unwrap().1,
            "localhost:3000"
        );
        for bad in [
            "http://git.example.test",
            "git@example.test:o/r",
            "https://u@git.example.test",
            "ssh://git.example.test",
            "https://",
        ] {
            assert!(git_target(bad).is_err(), "{bad}");
        }
    }
}
