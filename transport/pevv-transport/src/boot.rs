//! First-copy transfer ("bootstrap") to an empty device: the gate on the sending side and the
//! resumable part file on the receiving side (docs/TRANSPORT.md section 5.1, steps 3 to 5).
//!
//! Ciphertext only. The file is the sealed vault, never opened here. It is hashed as a whole
//! (SHA-256); the receiver keeps what it has received in a part file so that a broken transfer
//! resumes where it stopped, and verifies the hash before anything is handed to the host.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::psp::BootBegin;

/// How long after the person approves a pairing the new device may fetch the vault.
pub const GRANT_TTL: Duration = Duration::from_secs(15 * 60);
/// Default size of one BOOT_CHUNK on the wire.
pub const DEFAULT_CHUNK: usize = 64 * 1024;
/// Default limit for a whole transfer, however large the vault is (each read also has the
/// per-message idle timeout of the engine).
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(30 * 60);

const PART_FILE: &str = "bootstrap.part";
const META_FILE: &str = "bootstrap.json";

/// Which nodes the person has approved to receive the first copy of the vault. A grant is made
/// when the pairing is approved, is spent when the transfer succeeds and expires on its own.
#[derive(Clone, Default)]
pub struct BootGate {
    grants: Arc<Mutex<HashMap<String, Instant>>>,
}

impl BootGate {
    /// An empty gate: nobody may fetch a first copy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Let `node` fetch the vault for `ttl`.
    pub fn grant(&self, node: &str, ttl: Duration) {
        self.grants
            .lock()
            .insert(node.to_ascii_lowercase(), Instant::now() + ttl);
    }

    /// Whether `node` holds a live grant.
    pub fn permits(&self, node: &str) -> bool {
        let mut g = self.grants.lock();
        let key = node.to_ascii_lowercase();
        match g.get(&key) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                g.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Spend or cancel a grant (transfer done, or the node was removed).
    pub fn revoke(&self, node: &str) {
        self.grants.lock().remove(&node.to_ascii_lowercase());
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct PartMeta {
    vault: String,
    rev: u64,
    hash: String,
    size: u64,
}

/// What the receiver has so far. On disk (`dir` set) it survives a restart; in memory it lives
/// for one attempt.
pub(crate) struct Part {
    dir: Option<PathBuf>,
    mem: Vec<u8>,
    have: u64,
    meta: Option<PartMeta>,
    hasher: Sha256,
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e)
}

impl Part {
    /// Open whatever was saved for `vault`. A part file of another vault, or with no usable
    /// metadata, is thrown away.
    pub fn open(dir: Option<PathBuf>, vault: &str) -> Part {
        let mut p = Part {
            dir,
            mem: Vec::new(),
            have: 0,
            meta: None,
            hasher: Sha256::new(),
        };
        let Some(d) = p.dir.clone() else { return p };
        let meta: Option<PartMeta> = fs::read(d.join(META_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let len = fs::metadata(d.join(PART_FILE)).map(|m| m.len()).ok();
        match (meta, len) {
            (Some(m), Some(len)) if m.vault == vault && !m.hash.is_empty() => {
                p.have = len.min(m.size);
                p.meta = Some(m);
            }
            _ => p.discard(),
        }
        p
    }

    /// Bytes already held.
    pub fn have(&self) -> u64 {
        self.have
    }

    /// SHA-256 (hex) of the whole file the held bytes belong to; empty when nothing is held.
    pub fn saved_hash(&self) -> String {
        match (&self.meta, self.have) {
            (Some(m), h) if h > 0 => m.hash.clone(),
            _ => String::new(),
        }
    }

    /// The sender announced `b`. Continue the held bytes when the file is the same and the sender
    /// starts where they end; otherwise start over.
    pub fn begin(&mut self, b: &BootBegin) -> Result<()> {
        if b.offset > b.size {
            return Err(Error::Protocol("offset past the end of the file".into()));
        }
        let same = self
            .meta
            .as_ref()
            .is_some_and(|m| m.hash == b.hash && m.size == b.size && m.vault == b.vault);
        if b.offset != 0 && (!same || b.offset != self.have) {
            return Err(Error::Protocol("resume offset does not match".into()));
        }
        if b.offset == 0 {
            self.reset();
        }
        self.meta = Some(PartMeta {
            vault: b.vault.clone(),
            rev: b.rev,
            hash: b.hash.clone(),
            size: b.size,
        });
        self.rehash()?;
        if let Some(d) = &self.dir {
            fs::create_dir_all(d).map_err(io)?;
            let meta =
                serde_json::to_vec(&self.meta).map_err(|e| Error::Protocol(e.to_string()))?;
            fs::write(d.join(META_FILE), meta).map_err(io)?;
            // `set_len` needs plain write access (an append-only handle is refused on Windows).
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(d.join(PART_FILE))
                .map_err(io)?;
            f.set_len(self.have).map_err(io)?;
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.mem.clear();
        self.have = 0;
        self.hasher = Sha256::new();
        if let Some(d) = &self.dir {
            let _ = fs::remove_file(d.join(PART_FILE));
        }
    }

    /// Feed the bytes already held through the hasher again (its state cannot be saved).
    fn rehash(&mut self) -> Result<()> {
        self.hasher = Sha256::new();
        if self.have == 0 {
            return Ok(());
        }
        match &self.dir {
            None => {
                let held = self.mem.get(..self.have as usize).unwrap_or(&[]);
                self.hasher.update(held);
            }
            Some(d) => {
                let mut f = File::open(d.join(PART_FILE)).map_err(io)?;
                let mut left = self.have;
                let mut buf = vec![0u8; 64 * 1024];
                while left > 0 {
                    let want = buf.len().min(left as usize);
                    let Some(slice) = buf.get_mut(..want) else {
                        break;
                    };
                    f.read_exact(slice).map_err(io)?;
                    self.hasher.update(&*slice);
                    left -= want as u64;
                }
            }
        }
        Ok(())
    }

    /// Append the next piece. It must start exactly where the held bytes end and must not run
    /// past the announced size.
    pub fn append(&mut self, off: u64, bytes: &[u8]) -> Result<()> {
        let size = self.meta.as_ref().map_or(0, |m| m.size);
        if off != self.have {
            return Err(Error::Protocol(
                "chunk is not at the expected offset".into(),
            ));
        }
        if self.have + bytes.len() as u64 > size {
            return Err(Error::Protocol("more bytes than announced".into()));
        }
        match &self.dir {
            None => self.mem.extend_from_slice(bytes),
            Some(d) => {
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(d.join(PART_FILE))
                    .map_err(io)?;
                f.write_all(bytes).map_err(io)?;
            }
        }
        self.hasher.update(bytes);
        self.have += bytes.len() as u64;
        Ok(())
    }

    /// Whether every announced byte is held.
    pub fn complete(&self) -> bool {
        self.meta.as_ref().is_some_and(|m| m.size == self.have)
    }

    /// The announced size of the whole file.
    pub fn size(&self) -> u64 {
        self.meta.as_ref().map_or(0, |m| m.size)
    }

    /// The announced SHA-256 (hex) of the whole file.
    pub fn hash(&self) -> String {
        self.meta
            .as_ref()
            .map(|m| m.hash.clone())
            .unwrap_or_default()
    }

    /// Verify the SHA-256 of the whole file and return it. A mismatch throws the part away, so
    /// the next attempt starts clean.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let want = self.hash();
        let got = hex::encode(self.hasher.clone().finalize());
        if !self.complete() || got != want {
            self.discard();
            return Err(Error::Invalid(
                "the received file does not match its hash".into(),
            ));
        }
        match &self.dir {
            None => Ok(std::mem::take(&mut self.mem)),
            Some(d) => fs::read(d.join(PART_FILE)).map_err(io),
        }
    }

    /// Forget everything held (after success, a mismatch or a cancel).
    pub fn discard(&mut self) {
        self.mem.clear();
        self.have = 0;
        self.meta = None;
        self.hasher = Sha256::new();
        if let Some(d) = &self.dir {
            let _ = fs::remove_file(d.join(PART_FILE));
            let _ = fs::remove_file(d.join(META_FILE));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psp::hash_hex;

    fn begin(vault: &str, data: &[u8], offset: u64) -> BootBegin {
        BootBegin {
            vault: vault.into(),
            rev: 4,
            hash: hash_hex(data),
            size: data.len() as u64,
            offset,
        }
    }

    #[test]
    fn grants_are_per_node_expire_and_are_spent() {
        let g = BootGate::new();
        assert!(!g.permits("AA"));
        g.grant("aa", Duration::from_secs(60));
        assert!(g.permits("AA"));
        assert!(!g.permits("bb"));
        g.revoke("aa");
        assert!(!g.permits("aa"));
        g.grant("aa", Duration::from_millis(0));
        assert!(!g.permits("aa"), "an expired grant does not count");
    }

    #[test]
    fn a_part_on_disk_resumes_and_verifies_the_whole_hash() {
        let dir = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
        let mut p = Part::open(Some(dir.path().to_path_buf()), "v1");
        assert_eq!(p.have(), 0);
        p.begin(&begin("v1", &data, 0)).unwrap();
        p.append(0, &data[..100_000]).unwrap();
        drop(p);

        // A later attempt (even after a restart) finds the 100,000 bytes and the file's hash.
        let mut p = Part::open(Some(dir.path().to_path_buf()), "v1");
        assert_eq!(p.have(), 100_000);
        assert_eq!(p.saved_hash(), hash_hex(&data));
        p.begin(&begin("v1", &data, 100_000)).unwrap();
        assert!(
            p.append(0, &data[..10]).is_err(),
            "must continue at the held offset"
        );
        p.append(100_000, &data[100_000..]).unwrap();
        assert!(p.complete());
        assert_eq!(p.finish().unwrap(), data);
    }

    #[test]
    fn a_mismatch_discards_the_part_and_other_vaults_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![7u8; 1000];
        let mut p = Part::open(Some(dir.path().to_path_buf()), "v1");
        p.begin(&begin("v1", &data, 0)).unwrap();
        let mut bad = data.clone();
        bad[500] ^= 1;
        p.append(0, &bad).unwrap();
        assert!(matches!(p.finish(), Err(Error::Invalid(_))));
        assert_eq!(Part::open(Some(dir.path().to_path_buf()), "v1").have(), 0);

        let mut p = Part::open(Some(dir.path().to_path_buf()), "v1");
        p.begin(&begin("v1", &data, 0)).unwrap();
        p.append(0, &data[..10]).unwrap();
        assert_eq!(
            Part::open(Some(dir.path().to_path_buf()), "other").have(),
            0
        );
    }

    #[test]
    fn the_sender_cannot_exceed_its_announcement_or_resume_elsewhere() {
        let data = vec![1u8; 100];
        let mut p = Part::open(None, "v");
        p.begin(&begin("v", &data, 0)).unwrap();
        assert!(p.append(0, &[1u8; 101]).is_err());
        assert!(
            p.begin(&begin("v", &data, 50)).is_err(),
            "nothing held to resume from"
        );
        assert!(p.begin(&begin("v", &data, 101)).is_err());
    }

    #[test]
    fn memory_mode_works_without_a_folder() {
        let data = vec![9u8; 5000];
        let mut p = Part::open(None, "v");
        p.begin(&begin("v", &data, 0)).unwrap();
        p.append(0, &data[..2000]).unwrap();
        p.append(2000, &data[2000..]).unwrap();
        assert_eq!(p.finish().unwrap(), data);
    }
}
