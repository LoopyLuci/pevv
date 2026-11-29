//! Auto-update, Tauri side. The webview asks `update_check` (on start and daily, only if the person
//! left checking on) and shows an "Update now" / "Later" prompt; only `update_install` downloads and
//! installs, and only after the person pressed the button, or in "Auto-download and install" mode (when the
//! vault is locked, or as the app quits via `install_on_quit`).
//!
//! The release is fetched from the endpoint in `tauri.conf.json` and its minisign signature is
//! checked by `tauri-plugin-updater` against the `pubkey` there; that check cannot be turned off.
//! While the pubkey is the placeholder the updater is disabled and both commands say so.

use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};

/// What `tauri.conf.json` holds until a maintainer pastes the real public key (docs/CLIENT_DESKTOP.md).
pub const PUBKEY_PLACEHOLDER: &str = "REPLACE_WITH_UPDATER_PUBKEY";

/// The update found by the last check, and its package once downloaded and verified, so the install
/// is exactly what was offered. Replaced by each check.
#[derive(Default)]
pub struct Pending(Mutex<Slot>, AtomicBool);

impl Pending {
    /// The slot, or an error string for the webview (never a panic) if a thread died holding it.
    fn slot(&self) -> Result<std::sync::MutexGuard<'_, Slot>, String> {
        self.0.lock().map_err(|_| "updater-state".to_string())
    }
}

#[derive(Default)]
struct Slot {
    update: Option<Update>,
    bytes: Option<Vec<u8>>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub current: String,
    pub notes: Option<String>,
}

/// True when the configured pubkey is a real one (not empty, not the placeholder).
pub fn pubkey_usable(pubkey: &str) -> bool {
    let p = pubkey.trim();
    !p.is_empty() && p != PUBKEY_PLACEHOLDER
}

fn configured_pubkey(app: &AppHandle) -> String {
    app.config().plugins.0.get("updater").and_then(|v| v.get("pubkey")).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// Is the updater on in this build? (`false` while the pubkey is the placeholder.)
#[tauri::command]
pub fn update_enabled(app: AppHandle) -> bool {
    pubkey_usable(&configured_pubkey(&app))
}

/// Ask the endpoint whether a newer signed release exists. `None` when up to date or disabled.
#[tauri::command]
pub async fn update_check(app: AppHandle, pending: State<'_, Pending>) -> Result<Option<UpdateInfo>, String> {
    if !pubkey_usable(&configured_pubkey(&app)) {
        return Ok(None);
    }
    let updater = app.updater().map_err(|e| e.to_string())?;
    let found = updater.check().await.map_err(|e| e.to_string())?;
    let info = found.as_ref().map(|u| UpdateInfo { version: u.version.clone(), current: u.current_version.clone(), notes: u.body.clone() });
    let mut slot = pending.slot()?;
    // The same version found again keeps its downloaded package; anything else starts over.
    let same = matches!((&slot.update, &found), (Some(a), Some(b)) if a.version == b.version);
    if !same {
        slot.bytes = None;
    }
    slot.update = found;
    Ok(info)
}

/// Download the offered update and check its signature, but do not install it. Safe to call in the
/// background; `update_install` then installs without another download.
#[tauri::command]
pub async fn update_download(app: AppHandle, pending: State<'_, Pending>) -> Result<(), String> {
    if !pubkey_usable(&configured_pubkey(&app)) {
        return Err("updater-disabled".into());
    }
    let update = pending.slot()?.update.clone().ok_or_else(|| "no-update".to_string())?;
    if pending.slot()?.bytes.is_some() {
        return Ok(());
    }
    // `download` verifies the minisign signature against the configured pubkey.
    let bytes = update.download(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
    pending.slot()?.bytes = Some(bytes);
    Ok(())
}

/// The webview says whether "Auto-download and install" is on, so quitting may install a verified download.
#[tauri::command]
pub fn update_set_quit_install(on: bool, pending: State<'_, Pending>) {
    pending.1.store(on, Ordering::SeqCst);
}

/// What quitting installs: the offered update with its downloaded (so signature-checked) package, and only
/// when the silent mode is on and the updater is enabled. Anything missing means nothing to do.
fn quit_job<U, B>(on: bool, usable: bool, update: Option<U>, bytes: Option<B>) -> Option<(U, B)> {
    if !on || !usable {
        return None;
    }
    update.zip(bytes)
}

/// Called as the app quits (tray Quit, `RunEvent::ExitRequested`). If a verified update is waiting and the
/// silent mode is on, runs `lock` (the vault must be locked first) and then installs it without relaunching.
/// The package is taken, so a second call (both exit paths fire) does nothing. The plugin re-verifies the
/// minisign signature inside `install`; a failure only logs, since the app is quitting anyway.
pub fn install_on_quit(app: &AppHandle, lock: impl FnOnce()) {
    let Some(pending) = app.try_state::<Pending>() else { return };
    let usable = pubkey_usable(&configured_pubkey(app));
    let job = {
        let Ok(mut slot) = pending.0.lock() else { return };
        let on = pending.1.load(Ordering::SeqCst);
        if quit_job(on, usable, slot.update.as_ref(), slot.bytes.as_ref()).is_none() {
            return;
        }
        slot.update.take().zip(slot.bytes.take())
    };
    let Some((update, bytes)) = job else { return };
    lock();
    if let Err(e) = update.install(bytes) {
        eprintln!("PEVV: update install on quit failed: {e}");
    }
}

/// Install (downloading first if needed) and restart. The package is verified again by the plugin
/// before it runs. The webview calls this only when the chosen mode and the vault state allow it.
#[tauri::command]
pub async fn update_install(app: AppHandle, pending: State<'_, Pending>) -> Result<(), String> {
    if !pubkey_usable(&configured_pubkey(&app)) {
        return Err("updater-disabled".into());
    }
    let (update, bytes) = {
        let slot = pending.slot()?;
        (slot.update.clone().ok_or_else(|| "no-update".to_string())?, slot.bytes.clone())
    };
    match bytes {
        Some(b) => update.install(b).map_err(|e| e.to_string())?,
        None => update.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?,
    }
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_and_empty_keys_are_not_usable() {
        assert!(!pubkey_usable(""));
        assert!(!pubkey_usable("  "));
        assert!(!pubkey_usable(PUBKEY_PLACEHOLDER));
        assert!(!pubkey_usable(&format!(" {PUBKEY_PLACEHOLDER}\n")));
        assert!(pubkey_usable("dW50cnVzdGVkIGNvbW1lbnQ6"));
    }

    #[test]
    fn a_new_state_holds_nothing_to_install() {
        let p = Pending::default();
        let slot = p.0.lock().unwrap();
        assert!(slot.update.is_none() && slot.bytes.is_none());
    }

    #[test]
    fn quit_installs_only_a_downloaded_update_in_silent_mode() {
        assert_eq!(quit_job(true, true, Some("u"), Some(vec![1u8])), Some(("u", vec![1u8])));
        // Mode off, updater disabled (placeholder key), nothing offered, or not downloaded yet: leave it.
        assert!(quit_job(false, true, Some("u"), Some(1u8)).is_none());
        assert!(quit_job(true, false, Some("u"), Some(1u8)).is_none());
        assert!(quit_job(true, true, None::<&str>, Some(1u8)).is_none());
        assert!(quit_job(true, true, Some("u"), None::<u8>).is_none());
    }

    #[test]
    fn the_quit_flag_starts_off() {
        assert!(!Pending::default().1.load(Ordering::SeqCst));
    }

    #[test]
    fn update_info_serializes_camel_case() {
        let v = serde_json::to_value(UpdateInfo { version: "0.3.0".into(), current: "0.2.0".into(), notes: None }).unwrap();
        assert_eq!(v["version"], "0.3.0");
        assert_eq!(v["current"], "0.2.0");
        assert!(v["notes"].is_null());
    }
}
