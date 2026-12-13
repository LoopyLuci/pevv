// SPDX-License-Identifier: MIT
// Copyright (c) LoopyLuci.
//! Where an enrolled machine keeps its identity: one file per Git host under `%APPDATA%\pevv-id` (Windows) or
//! `~/.config/pevv-id`, or `PEVV_ID_HOME`. The private key is sealed with DPAPI for this Windows user; elsewhere the
//! file is readable by its owner only.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::signed::Identity;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Entry {
    pub v: u32,
    /// `https` (or `http` for this machine).
    pub protocol: String,
    /// Host, with the port unless it is the scheme's default.
    pub host: String,
    pub issuer: String,
    pub audience: String,
    pub scope: String,
    /// The server key fingerprint trusted at enrolment.
    pub pin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    #[serde(default)]
    pub allow_classical_tls: bool,
    pub device_id: String,
    pub name: String,
    key: String,
}

/// Lower case, without the scheme's default port.
pub fn normal_host(protocol: &str, host: &str) -> String {
    let host = host.to_ascii_lowercase();
    let default = if protocol == "https" { ":443" } else { ":80" };
    host.strip_suffix(default)
        .map(str::to_owned)
        .unwrap_or(host)
}

/// The folder the entries live in.
///
/// # Errors
/// If no home folder is known.
pub fn home() -> io::Result<PathBuf> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = var("PEVV_ID_HOME") {
        return Ok(dir);
    }
    let base = if cfg!(windows) {
        var("APPDATA")
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    };
    base.map(|b| b.join("pevv-id"))
        .ok_or_else(|| io::Error::other("no home folder; set PEVV_ID_HOME"))
}

fn file_of(dir: &Path, protocol: &str, host: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{protocol}://{}", normal_host(protocol, host)));
    let name: String = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{name}.json"))
}

/// The entry for exactly this scheme, host and port.
///
/// # Errors
/// If there is a file and it cannot be read.
pub fn load(dir: &Path, protocol: &str, host: &str) -> io::Result<Option<Entry>> {
    let path = file_of(dir, protocol, host);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let entry: Entry = serde_json::from_str(&text)
        .map_err(|_| io::Error::other(format!("{} is damaged", path.display())))?;
    let same =
        entry.v == 1 && entry.protocol == protocol && entry.host == normal_host(protocol, host);
    Ok(same.then_some(entry))
}

/// Every enrolled host.
///
/// # Errors
/// If the folder cannot be read.
pub fn all(dir: &Path) -> io::Result<Vec<Entry>> {
    let listing = match std::fs::read_dir(dir) {
        Ok(l) => l,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out: Vec<Entry> = listing
        .filter_map(|f| f.ok())
        .filter(|f| f.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|f| serde_json::from_str(&std::fs::read_to_string(f.path()).ok()?).ok())
        .collect();
    out.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(out)
}

/// # Errors
/// If the file cannot be written.
pub fn save(dir: &Path, entry: &mut Entry, identity: &Identity) -> io::Result<()> {
    let seeds = Zeroizing::new(identity.seeds());
    entry.key = B64.encode(seal(&seeds[..])?);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    let path = file_of(dir, &entry.protocol, &entry.host);
    let temp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&temp)?
        .write_all(serde_json::to_string_pretty(entry)?.as_bytes())?;
    std::fs::rename(&temp, &path)
}

/// Returns whether there was one.
///
/// # Errors
/// If the file exists and cannot be removed.
pub fn remove(dir: &Path, protocol: &str, host: &str) -> io::Result<bool> {
    match std::fs::remove_file(file_of(dir, protocol, host)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl Entry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol: &str,
        host: &str,
        issuer: &str,
        audience: &str,
        scope: &str,
        pin: &str,
        device_id: &str,
        name: &str,
    ) -> Entry {
        Entry {
            v: 1,
            protocol: protocol.to_owned(),
            host: normal_host(protocol, host),
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            scope: scope.to_owned(),
            pin: pin.to_owned(),
            ca: None,
            allow_classical_tls: false,
            device_id: device_id.to_owned(),
            name: name.to_owned(),
            key: String::new(),
        }
    }

    /// # Errors
    /// If the key was sealed by another Windows user or the file is damaged.
    pub fn identity(&self) -> io::Result<Identity> {
        let sealed = B64
            .decode(&self.key)
            .map_err(|_| io::Error::other("the stored key is damaged"))?;
        let seeds = Zeroizing::new(unseal(&sealed)?);
        let (Some(ed), Some(ml)) = (seeds.get(..32), seeds.get(32..64)) else {
            return Err(io::Error::other("the stored key is damaged"));
        };
        let take = |s: &[u8]| {
            <[u8; 32]>::try_from(s).map_err(|_| io::Error::other("the stored key is damaged"))
        };
        Ok(Identity::from_seeds(take(ed)?, take(ml)?))
    }
}

#[cfg(not(windows))]
fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unseal(sealed: &[u8]) -> io::Result<Vec<u8>> {
    Ok(sealed.to_vec())
}

#[cfg(windows)]
fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(plain, true)
}

#[cfg(windows)]
fn unseal(sealed: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(sealed, false)
}

/// Windows Data Protection API, for the current user.
#[cfg(windows)]
fn dpapi(input: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const PURPOSE: &[u8] = b"pevv-id/1/device-key";
    let blob = |b: &[u8]| CRYPT_INTEGER_BLOB {
        cbData: b.len() as u32,
        pbData: b.as_ptr().cast_mut(),
    };
    let (data, entropy) = (blob(input), blob(PURPOSE));
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: the input blobs point at slices that outlive the call, which does not write to them; `out` is allocated
    // by the call and released with LocalFree after it has been copied.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &data,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let copy = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_found_only_by_its_own_scheme_host_and_port() {
        let dir = std::env::temp_dir().join(format!("pevv-id-store-{}", std::process::id()));
        let identity = Identity::generate().unwrap();
        let mut e = Entry::new(
            "https",
            "Git.Example.test:443",
            "https://id.example.test",
            "https://git.example.test",
            "repo:read",
            "00",
            "d1",
            "test",
        );
        save(&dir, &mut e, &identity).unwrap();
        let found = load(&dir, "https", "git.example.test").unwrap().unwrap();
        assert_eq!(found.identity().unwrap().public(), identity.public());
        for (protocol, host) in [
            ("http", "git.example.test"),
            ("https", "git.example.test:8443"),
            ("https", "git.example.test.evil.test"),
            ("https", "example.test"),
        ] {
            assert!(
                load(&dir, protocol, host).unwrap().is_none(),
                "{protocol}://{host}"
            );
        }
        let text = std::fs::read_to_string(file_of(&dir, "https", "git.example.test")).unwrap();
        #[cfg(windows)]
        assert!(
            !text.contains(&B64.encode(identity.seeds())),
            "the key is sealed on Windows"
        );
        assert!(text.contains("git.example.test"));
        assert!(remove(&dir, "https", "git.example.test").unwrap());
        assert!(!remove(&dir, "https", "git.example.test").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
