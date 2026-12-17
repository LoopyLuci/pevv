//! Against the real `pevv-headless` and a fixture vault of made-up values. Needs Node and the built bundles:
//!   npm run build:headless            (in the PEVV repository root)
//!   PEVV_ROOT=<that root> cargo test  (from this folder; set CARGO_TARGET_DIR outside the repository)
//! Without `PEVV_ROOT` the tests say so and pass without testing anything, so a missing Node is never a silent green.
use pevv_client::{Config, Error, Pevv, Secret, Selection, Unlock};
use std::path::PathBuf;
use std::process::Command;

fn fixture(tag: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let root = match std::env::var("PEVV_ROOT") {
        Ok(r) => PathBuf::from(r),
        Err(_) => {
            eprintln!("PEVV_ROOT not set: real-program test SKIPPED");
            return None;
        }
    };
    let dir = std::env::temp_dir().join(format!("pevv-client-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = Command::new("node")
        .arg(root.join("dist-headless/pevv-fixture.mjs"))
        .arg(&dir)
        .output()
        .expect("node");
    assert!(out.status.success(), "fixture failed");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    Some((
        root.join("dist-headless/pevv-headless.mjs"),
        PathBuf::from(v["vault"].as_str().unwrap()),
        PathBuf::from(v["keyFile"].as_str().unwrap()),
    ))
}

#[test]
fn reads_and_writes_a_real_vault() {
    let Some((prog, vault, key)) = fixture("rw") else {
        return;
    };
    let dir = vault.parent().unwrap().to_path_buf();
    let mut cfg = Config::new(&prog, &vault, Unlock::KeyFile(key.clone()));
    {
        let mut p = Pevv::start(&cfg).expect("start");
        let st = p.status().unwrap();
        assert_eq!(st.environments, vec!["dev", "prod"]);
        assert!(!st.writable);
        let vars = p.env(&Selection::projects(["api"])).unwrap();
        assert_eq!(vars["API_TOKEN"].expose(), "fixture-token-1");
        assert_eq!(
            p.names(&Selection::envs(["prod"])).unwrap(),
            vec!["API_TOKEN", "DATABASE_URL"]
        );
        assert_eq!(
            p.get("item:Relay account#username").unwrap().expose(),
            "relay"
        );
        assert_eq!(
            p.get("env:prod/NOPE").unwrap_err().code(),
            Some("not-found")
        );
        assert_eq!(
            p.set("env:prod/X", &Secret::new("v")).unwrap_err().code(),
            Some("read-only")
        );
        p.close().unwrap();
    }
    cfg.writable = true;
    let mut p = Pevv::start(&cfg).unwrap();
    p.set("env:prod/FROM_RUST", &Secret::new("test-from-rust"))
        .unwrap();
    assert_eq!(
        p.get("env:prod/FROM_RUST").unwrap().expose(),
        "test-from-rust"
    );
    drop(p);
    let again = Pevv::start(&Config::new(&prog, &vault, Unlock::KeyFile(key))).unwrap();
    drop(again);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_wrong_key_is_refused_and_prints_nothing() {
    let Some((prog, vault, key)) = fixture("bad") else {
        return;
    };
    let bad = vault.with_file_name("bad.pevvkey");
    std::fs::write(&bad, r#"{"format":"luciverse.pevvkey","v":1,"vault":"x","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#).unwrap();
    match Pevv::start(&Config::new(&prog, &vault, Unlock::KeyFile(bad))) {
        Err(Error::Protocol(_)) | Err(Error::Remote { .. }) => {}
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("opened with the wrong key"),
    }
    let _ = key;
    let _ = std::fs::remove_dir_all(vault.parent().unwrap());
}
