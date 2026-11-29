//! First-copy transfer to an empty device, engine to engine over an in-memory byte pipe: many
//! chunks, a whole-file hash, resume after a cut, a timeout, a tampered file, and the gate that
//! only lets an approved device fetch it. Real engines and real stores; only the pipe is in memory.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pevv_transport::engine::EventSink;
use pevv_transport::psp::{
    hash_hex, read_message, write_message, BootBegin, BootChunkHeader, BootEnd, Hello, Message,
    CAP_BOOT,
};
use pevv_transport::{AllowList, Engine, Error, MemoryStore, SyncEvent, VaultStore};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

const SENDER: &str = "aa";
const EMPTY: &str = "bb";

fn vault_bytes(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
        .collect()
}

struct Node {
    store: Arc<MemoryStore>,
    engine: Engine,
    events: Arc<Mutex<Vec<SyncEvent>>>,
}

fn node(vault: &str, peer: &str, dir: Option<&std::path::Path>, chunk: usize) -> Node {
    let store = Arc::new(MemoryStore::new(vault, "dev"));
    let allow = AllowList::new();
    allow.allow(peer);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink: EventSink = {
        let e = events.clone();
        Arc::new(move |ev| e.lock().unwrap().push(ev))
    };
    let mut engine = Engine::new(store.clone(), allow, sink)
        .with_idle_timeout(Duration::from_secs(5))
        .with_boot_chunk(chunk);
    if let Some(d) = dir {
        engine = engine.with_boot_dir(d.to_path_buf());
    }
    Node {
        store,
        engine,
        events,
    }
}

/// A link between a receiver and a sender that passes at most `limit` bytes from the sender to
/// the receiver and then drops both ends (a cut). The handle gives the bytes that crossed.
fn link(limit: usize) -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<usize>) {
    let (recv_io, recv_mid) = duplex(64 * 1024);
    let (send_io, send_mid) = duplex(64 * 1024);
    let h = tokio::spawn(async move {
        let (mut rr, mut rw) = tokio::io::split(recv_mid);
        let (mut sr, mut sw) = tokio::io::split(send_mid);
        let up = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut rr, &mut sw).await;
        });
        let mut buf = vec![0u8; 8192];
        let mut sent = 0usize;
        while sent < limit {
            let want = buf.len().min(limit - sent);
            match sr.read(&mut buf[..want]).await {
                Ok(n) if n > 0 => {
                    if rw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    sent += n;
                }
                _ => break,
            }
        }
        up.abort();
        sent
    });
    (recv_io, send_io, h)
}

#[tokio::test]
async fn an_empty_device_gets_a_multi_chunk_vault_with_a_whole_file_hash() {
    let data = vault_bytes(300_000);
    let dir = tempfile::tempdir().unwrap();
    let sender = node("v1", EMPTY, None, 4096);
    sender.store.write_local(9, &data);
    sender
        .engine
        .boot_gate()
        .grant(EMPTY, Duration::from_secs(60));
    let empty = node("", SENDER, Some(dir.path()), 4096);

    let (x, y) = duplex(64 * 1024);
    let (rep_e, rep_s) = tokio::join!(
        empty.engine.bootstrap(SENDER, x),
        sender.engine.serve(EMPTY, y)
    );
    let rep_e = rep_e.expect("bootstrap");
    rep_s.expect("serve");
    assert_eq!(rep_e.bootstrapped.as_ref().map(|h| h.rev), Some(9));
    assert_eq!(empty.store.vault_id(), "v1");
    assert_eq!(empty.store.current().unwrap(), data);
    assert_eq!(empty.store.head().unwrap().hash, hash_hex(&data));
    assert!(
        !sender.engine.boot_gate().permits(EMPTY),
        "the grant is spent"
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "no part file is left behind"
    );
    let ev = empty.events.lock().unwrap();
    assert!(ev
        .iter()
        .any(|e| matches!(e, SyncEvent::Bootstrapped { bytes, .. } if *bytes == 300_000)));
    assert!(sender
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, SyncEvent::BootSent { .. })));
}

#[tokio::test]
async fn a_large_vault_has_no_size_cap() {
    // 6 MiB in 1 MiB pieces: far past the old 400 KB sync cap.
    let data = vault_bytes(6 * 1024 * 1024 + 17);
    let sender = node("big", EMPTY, None, 1024 * 1024);
    sender.store.write_local(2, &data);
    sender
        .engine
        .boot_gate()
        .grant(EMPTY, Duration::from_secs(60));
    let empty = node("", SENDER, None, 1024 * 1024);
    let (x, y) = duplex(256 * 1024);
    let (a, b) = tokio::join!(
        empty.engine.bootstrap(SENDER, x),
        sender.engine.serve(EMPTY, y)
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(empty.store.current().unwrap(), data);
}

#[tokio::test]
async fn a_cut_transfer_resumes_from_the_saved_bytes() {
    let data = vault_bytes(400_000);
    let dir = tempfile::tempdir().unwrap();
    let sender = node("v1", EMPTY, None, 8192);
    sender.store.write_local(3, &data);
    sender
        .engine
        .boot_gate()
        .grant(EMPTY, Duration::from_secs(60));
    let empty = node("", SENDER, Some(dir.path()), 8192);

    // First attempt: the link dies after about 150,000 bytes have gone to the receiver.
    let (r_io, s_io, cut) = link(150_000);
    let (a, _b) = tokio::join!(
        empty.engine.bootstrap(SENDER, r_io),
        sender.engine.serve(EMPTY, s_io)
    );
    cut.await.unwrap();
    assert!(a.is_err(), "the cut link ends the attempt in an error");
    assert!(empty.store.current().is_none(), "nothing half-adopted");
    let part = std::fs::metadata(dir.path().join("bootstrap.part"))
        .expect("the part file is kept")
        .len();
    assert!(part > 100_000 && part < 400_000, "kept {part} bytes");

    // Second attempt (the grant is still good): only the rest crosses the link.
    let (r_io, s_io, counter) = link(usize::MAX);
    let (a, b) = tokio::join!(
        empty.engine.bootstrap(SENDER, r_io),
        sender.engine.serve(EMPTY, s_io)
    );
    a.expect("resumed");
    b.expect("served");
    let crossed = counter.await.unwrap();
    assert_eq!(empty.store.current().unwrap(), data);
    assert!(
        (crossed as u64) < 400_000 - part + 4_000,
        "resume sent {crossed} bytes after {part} were already held"
    );
}

#[tokio::test]
async fn the_sender_honours_a_resume_only_for_the_same_file() {
    // Speak the protocol by hand: ask to resume at 5000 of a file whose hash differs.
    let data = vault_bytes(20_000);
    let sender = node("v1", EMPTY, None, 4096);
    sender.store.write_local(3, &data);
    sender
        .engine
        .boot_gate()
        .grant(EMPTY, Duration::from_secs(60));
    let (mut x, y) = duplex(64 * 1024);
    let serve = tokio::spawn(async move { sender.engine.serve(EMPTY, y).await });
    write_message(
        &mut x,
        &Message::Hello(Hello {
            psp: 1,
            vault: String::new(),
            dev: "d".into(),
            rev: 0,
            hash: String::new(),
            caps: vec![CAP_BOOT.into()],
        }),
    )
    .await
    .unwrap();
    assert!(matches!(
        read_message(&mut x).await.unwrap(),
        Some(Message::Hello(_))
    ));
    write_message(
        &mut x,
        &Message::BootWant(pevv_transport::psp::BootWant {
            vault: "v1".into(),
            offset: 5000,
            hash: hash_hex(b"some other file"),
        }),
    )
    .await
    .unwrap();
    match read_message(&mut x).await.unwrap() {
        Some(Message::BootBegin(b)) => {
            assert_eq!(b.offset, 0, "a different file restarts from zero");
            assert_eq!(b.size, 20_000);
            assert_eq!(b.hash, hash_hex(&data));
        }
        other => panic!("unexpected {other:?}"),
    }
    drop(x);
    let _ = serve.await;
}

#[tokio::test]
async fn a_device_without_a_grant_gets_nothing() {
    let sender = node("v1", EMPTY, None, 4096);
    sender.store.write_local(3, &vault_bytes(10_000));
    // allowed to sync, but the person never approved a pairing with it
    let empty = node("", SENDER, None, 4096);
    let (x, y) = duplex(64 * 1024);
    let (a, b) = tokio::join!(
        empty.engine.bootstrap(SENDER, x),
        sender.engine.serve(EMPTY, y)
    );
    assert!(a.is_err() && b.is_err());
    assert!(empty.store.current().is_none());
    assert!(sender
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, SyncEvent::Refused { reason, .. } if reason == "no-bootstrap")));
}

#[tokio::test]
async fn a_peer_that_goes_quiet_times_out_instead_of_hanging() {
    let empty = node("", SENDER, None, 4096);
    let engine = empty.engine.with_idle_timeout(Duration::from_millis(150));
    let (x, mut y) = duplex(64 * 1024);
    let t = tokio::spawn(async move {
        // answers HELLO, then says nothing
        let _ = read_message(&mut y).await;
        write_message(
            &mut y,
            &Message::Hello(Hello {
                psp: 1,
                vault: "v1".into(),
                dev: "s".into(),
                rev: 3,
                hash: "x".into(),
                caps: vec![CAP_BOOT.into()],
            }),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let r = engine.bootstrap(SENDER, x).await;
    assert!(matches!(r, Err(Error::Timeout)), "got {r:?}");
    t.abort();
}

#[tokio::test]
async fn the_overall_deadline_stops_a_trickle() {
    let empty = node("", SENDER, None, 4096);
    let engine = empty.engine.with_boot_deadline(Duration::from_millis(200));
    let (x, mut y) = duplex(64 * 1024);
    let t = tokio::spawn(async move {
        let _ = read_message(&mut y).await;
        let _ = write_message(
            &mut y,
            &Message::Hello(Hello {
                psp: 1,
                vault: "v1".into(),
                dev: "s".into(),
                rev: 3,
                hash: "x".into(),
                caps: vec![CAP_BOOT.into()],
            }),
        )
        .await;
        let _ = read_message(&mut y).await; // BOOT_WANT
        let _ = write_message(
            &mut y,
            &Message::BootBegin(BootBegin {
                vault: "v1".into(),
                rev: 3,
                hash: "0".repeat(64),
                size: 1_000_000,
                offset: 0,
            }),
        )
        .await;
        for i in 0..100u64 {
            let h = BootChunkHeader { off: i, len: 1 };
            if write_message(&mut y, &Message::BootChunk(h, vec![0]))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let r = engine.bootstrap(SENDER, x).await;
    assert!(matches!(r, Err(Error::Timeout)), "got {r:?}");
    t.abort();
}

#[tokio::test]
async fn a_tampered_file_is_refused_and_nothing_is_adopted() {
    let data = vault_bytes(30_000);
    let empty = node("", SENDER, None, 4096);
    let (x, mut y) = duplex(64 * 1024);
    let honest_hash = hash_hex(&data);
    let t = tokio::spawn(async move {
        let _ = read_message(&mut y).await;
        write_message(
            &mut y,
            &Message::Hello(Hello {
                psp: 1,
                vault: "v1".into(),
                dev: "s".into(),
                rev: 3,
                hash: "x".into(),
                caps: vec![CAP_BOOT.into()],
            }),
        )
        .await
        .unwrap();
        let _ = read_message(&mut y).await;
        write_message(
            &mut y,
            &Message::BootBegin(BootBegin {
                vault: "v1".into(),
                rev: 3,
                hash: honest_hash.clone(),
                size: 30_000,
                offset: 0,
            }),
        )
        .await
        .unwrap();
        let mut bad = vault_bytes(30_000);
        bad[12_345] ^= 0xff;
        for (i, piece) in bad.chunks(10_000).enumerate() {
            let h = BootChunkHeader {
                off: (i * 10_000) as u64,
                len: piece.len() as u64,
            };
            write_message(&mut y, &Message::BootChunk(h, piece.to_vec()))
                .await
                .unwrap();
        }
        write_message(&mut y, &Message::BootEnd(BootEnd { hash: honest_hash }))
            .await
            .unwrap();
        // The receiver answers with ERR, never BYE.
        let m = read_message(&mut y).await;
        assert!(matches!(m, Ok(Some(Message::Err(_)))), "got {m:?}");
    });
    let r = empty.engine.bootstrap(SENDER, x).await;
    assert!(matches!(r, Err(Error::Invalid(_))), "got {r:?}");
    assert!(empty.store.current().is_none());
    assert_eq!(empty.store.vault_id(), "");
    t.await.unwrap();
}

#[tokio::test]
async fn a_store_that_does_not_accept_a_first_copy_never_gets_one() {
    let data = vault_bytes(5_000);
    let sender = node("v1", EMPTY, None, 4096);
    sender.store.write_local(3, &data);
    sender
        .engine
        .boot_gate()
        .grant(EMPTY, Duration::from_secs(60));
    let empty = node("", SENDER, None, 4096);
    empty.store.set_validator(|_, _| false); // stands in for validateFile failing
    let (x, y) = duplex(64 * 1024);
    let (a, b) = tokio::join!(
        empty.engine.bootstrap(SENDER, x),
        sender.engine.serve(EMPTY, y)
    );
    assert!(matches!(a, Err(Error::Invalid(_))), "got {a:?}");
    assert!(b.is_err(), "the sender is told it was refused");
    assert!(empty.store.current().is_none());
}

#[tokio::test]
async fn a_device_that_already_holds_a_vault_does_not_bootstrap() {
    let have = node("v1", SENDER, None, 4096);
    have.store.write_local(1, b"x");
    let (x, _y) = duplex(1024);
    assert!(matches!(
        have.engine.bootstrap(SENDER, x).await,
        Err(Error::Config(_))
    ));
}
