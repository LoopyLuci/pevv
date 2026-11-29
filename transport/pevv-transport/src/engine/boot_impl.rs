//! The first-copy transfer to an empty device, as two methods of the engine
//! (docs/TRANSPORT.md section 5.1, steps 3 to 5): [`Engine::bootstrap`] on the empty device and
//! the serving side inside `run`. A child module of `engine` so it can use its private state.
//!
//! The file is sent in chunks with no size cap, hashed as a whole, resumable from where the
//! receiver stopped, and bounded by an idle timeout per message and a deadline for the transfer.

use tokio::io::{AsyncRead, AsyncWrite};

use super::*;

/// A progress event every this many bytes.
const PROGRESS_STEP: u64 = 512 * 1024;

impl Engine {
    /// Keep the receiver's part file in `dir` so a broken transfer resumes (also across a restart).
    pub fn with_boot_dir(mut self, dir: PathBuf) -> Self {
        self.boot_dir = Some(dir);
        self
    }

    /// Size of one BOOT_CHUNK this engine sends (tests use small ones; default 64 KiB).
    pub fn with_boot_chunk(mut self, bytes: usize) -> Self {
        self.boot_chunk = bytes.clamp(1, MAX_BOOT_CHUNK);
        self
    }

    /// Limit for a whole first-copy transfer, on either side (default 30 minutes).
    pub fn with_boot_deadline(mut self, d: Duration) -> Self {
        self.boot_deadline = d;
        self
    }

    /// Share a gate (the transport grants it when the person approves a pairing).
    pub fn with_boot_gate(mut self, gate: BootGate) -> Self {
        self.boot = gate;
        self
    }

    /// Who may fetch the first copy of the vault from this device.
    pub fn boot_gate(&self) -> &BootGate {
        &self.boot
    }

    /// Record a stream that failed for a reason other than a deliberate refusal.
    pub fn report_failure(&self, peer: &str, e: &Error) {
        if !matches!(e, Error::Denied) {
            self.emit(SyncEvent::Failed {
                peer: peer.into(),
                reason: e.to_string(),
            });
        }
    }

    async fn put<S: AsyncWrite + Unpin>(&self, io: &mut S, m: &Message) -> Result<()> {
        match tokio::time::timeout(self.idle, write_message(io, m)).await {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout),
        }
    }

    /// The sending side: an approved, empty peer asked for the vault. Called from `run` after
    /// both HELLOs are exchanged.
    pub(super) async fn serve_boot<S>(
        &self,
        peer: &str,
        io: &mut S,
        report: &mut Report,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.boot.permits(peer) {
            return Err(self.deny(peer, io, "no-bootstrap").await);
        }
        let (Some(local), Some(bytes)) = (head_of(&*self.store), self.store.current()) else {
            return Err(self.deny(peer, io, "empty").await);
        };
        let want = loop {
            match self.next(io).await? {
                Some(Message::BootWant(w)) => break w,
                Some(Message::Unknown(_)) => continue,
                Some(Message::Err(e)) => {
                    return Err(Error::Protocol(format!("peer error: {}", e.code)))
                }
                _ => return Err(Error::Protocol("expected BOOT_WANT".into())),
            }
        };
        let hash = hash_hex(&bytes);
        let size = bytes.len() as u64;
        let vault = self.store.vault_id();
        // Honour a resume only for exactly this file.
        let offset = if want.vault == vault && want.hash == hash && want.offset <= size {
            want.offset
        } else {
            0
        };
        self.put(
            io,
            &Message::BootBegin(BootBegin {
                vault,
                rev: local.rev,
                hash: hash.clone(),
                size,
                offset,
            }),
        )
        .await?;
        let mut off = offset;
        while off < size {
            // Removing the device, or spending the grant, stops the transfer at the next chunk.
            if !self.allow.permits(peer) || !self.boot.permits(peer) {
                return Err(self.deny(peer, io, "revoked").await);
            }
            let end = (off + self.boot_chunk as u64).min(size);
            let piece = bytes
                .get(off as usize..end as usize)
                .ok_or_else(|| Error::Internal("chunk range".into()))?
                .to_vec();
            let header = BootChunkHeader {
                off,
                len: piece.len() as u64,
            };
            self.put(io, &Message::BootChunk(header, piece)).await?;
            off = end;
        }
        self.put(io, &Message::BootEnd(BootEnd { hash })).await?;
        // The receiver confirms with BYE once it has verified the hash and taken the file.
        loop {
            match self.next(io).await? {
                Some(Message::Bye) => break,
                Some(Message::Err(e)) => {
                    return Err(Error::Protocol(format!("peer error: {}", e.code)))
                }
                Some(_) => continue,
                None => {
                    return Err(Error::Protocol(
                        "closed before the receiver confirmed".into(),
                    ))
                }
            }
        }
        self.boot.revoke(peer);
        report.boot_sent = Some(size);
        self.emit(SyncEvent::BootSent {
            peer: peer.into(),
            bytes: size,
        });
        Ok(())
    }

    /// The receiving side, on a device that holds no vault: ask `peer` (already approved on
    /// both ends) for the first copy, take it in chunks, verify the SHA-256 of the whole file and
    /// hand it to [`VaultStore::adopt_first`]. Resumes from a saved part file.
    pub async fn bootstrap<S>(&self, peer: &str, io: S) -> Result<Report>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match tokio::time::timeout(self.boot_deadline, self.bootstrap_inner(peer, io)).await {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout),
        }
    }

    async fn bootstrap_inner<S>(&self, peer: &str, mut io: S) -> Result<Report>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.allow.permits(peer) {
            return Err(self.deny(peer, &mut io, "denied").await);
        }
        if !self.store.vault_id().is_empty() {
            return Err(Error::Config("this device already holds a vault".into()));
        }
        let key = (peer.to_string(), true);
        if !self.busy.lock().insert(key.clone()) {
            return Err(self.deny(peer, &mut io, "busy").await);
        }
        let _guard = BusyGuard {
            set: &self.busy,
            key,
        };
        let mut report = Report::default();
        self.put(
            &mut io,
            &Message::Hello(Hello {
                psp: PSP_VERSION,
                vault: String::new(),
                dev: self.store.device_id(),
                rev: 0,
                hash: String::new(),
                caps: vec![CAP_BOOT.to_string()],
            }),
        )
        .await?;
        let hello = loop {
            match self.next(&mut io).await? {
                Some(Message::Hello(h)) => break h,
                Some(Message::Unknown(_)) => continue,
                Some(Message::Err(e)) => {
                    return Err(Error::Protocol(format!("peer refused: {}", e.code)))
                }
                _ => return Err(Error::Protocol("expected HELLO first".into())),
            }
        };
        if hello.vault.is_empty() || !hello.caps.iter().any(|c| c == CAP_BOOT) {
            return Err(self.deny(peer, &mut io, "cannot-send").await);
        }
        let mut part = Part::open(self.boot_dir.clone(), &hello.vault);
        self.put(
            &mut io,
            &Message::BootWant(BootWant {
                vault: hello.vault.clone(),
                offset: part.have(),
                hash: part.saved_hash(),
            }),
        )
        .await?;
        let begin = loop {
            match self.next(&mut io).await? {
                Some(Message::BootBegin(b)) => break b,
                Some(Message::Unknown(_)) => continue,
                Some(Message::Err(e)) => {
                    return Err(Error::Protocol(format!("peer refused: {}", e.code)))
                }
                _ => return Err(Error::Protocol("expected BOOT_BEGIN".into())),
            }
        };
        if begin.vault != hello.vault || begin.hash.len() != 64 || begin.rev == 0 {
            part.discard();
            return Err(self.deny(peer, &mut io, "invalid").await);
        }
        if let Err(e) = part.begin(&begin) {
            part.discard();
            return Err(e);
        }
        let mut mark = part.have() / PROGRESS_STEP;
        while !part.complete() {
            match self.next(&mut io).await? {
                Some(Message::BootChunk(h, bytes)) => {
                    if !self.allow.permits(peer) {
                        return Err(self.deny(peer, &mut io, "revoked").await);
                    }
                    part.append(h.off, &bytes)?;
                    if part.have() / PROGRESS_STEP != mark {
                        mark = part.have() / PROGRESS_STEP;
                        self.emit(SyncEvent::BootProgress {
                            peer: peer.into(),
                            have: part.have(),
                            total: part.size(),
                        });
                    }
                }
                Some(Message::Unknown(_)) => {}
                Some(Message::Err(e)) => {
                    return Err(Error::Protocol(format!("peer error: {}", e.code)))
                }
                _ => return Err(Error::Protocol("unexpected message in a transfer".into())),
            }
        }
        let end = loop {
            match self.next(&mut io).await? {
                Some(Message::BootEnd(e)) => break e,
                Some(Message::Unknown(_)) => continue,
                _ => return Err(Error::Protocol("expected BOOT_END".into())),
            }
        };
        if end.hash != begin.hash {
            part.discard();
            let _ = self.deny(peer, &mut io, "hash").await;
            return Err(Error::Invalid(
                "the end of the file does not match its start".into(),
            ));
        }
        let bytes = match part.finish() {
            Ok(b) => b,
            Err(e) => {
                let _ = self.deny(peer, &mut io, "hash").await;
                return Err(e);
            }
        };
        let size = bytes.len() as u64;
        if !self.store.accept_first(&begin.vault, begin.rev, &bytes) {
            part.discard();
            let _ = self.deny(peer, &mut io, "invalid").await;
            return Err(Error::Invalid("rejected by the vault engine".into()));
        }
        match self.store.adopt_first(&begin.vault, begin.rev, bytes) {
            ApplyOutcome::Applied => {}
            _ => {
                part.discard();
                let _ = self.deny(peer, &mut io, "invalid").await;
                return Err(Error::Invalid("rejected by the vault engine".into()));
            }
        }
        part.discard();
        let _ = self.put(&mut io, &Message::Bye).await;
        let head = Head {
            rev: begin.rev,
            hash: begin.hash,
        };
        report.bootstrapped = Some(head.clone());
        self.emit(SyncEvent::BootProgress {
            peer: peer.into(),
            have: size,
            total: size,
        });
        self.emit(SyncEvent::Bootstrapped {
            peer: peer.into(),
            head,
            bytes: size,
        });
        Ok(report)
    }
}
