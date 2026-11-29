/**
 * The desktop app's side of device sync over Transferd (docs/TRANSPORT.md), in the webview.
 *
 * The Rust shell runs the transport (off by default, no relay unless the person adds one) and only
 * ever handles the **sealed** vault file. A file a peer sends is held by the shell; this module
 * takes it and hands it to `reconcileRemote(file, 'peer')`, the same merge the cloud copy and the
 * live roster use (`merge.ts`, see docs/SYNC.md), so there is one set of CAS and merge rules and
 * a locked window still stages the copy instead of installing it. Supabase stays a second lane:
 * nothing here switches it off, so when no peer is reachable the cloud copy carries on by itself.
 */
import { create } from 'zustand';
import { parseFile } from '../extension/bridge';
import type { DeviceNode, VaultFile } from '../model';
import { nodeToPublish, rosterPayload, type RosterView } from './transferd-roster';

export const EVENT = 'transport-event';
/** Reconcile with the peers this often while the transport runs (a safety net; writes push at once). */
export const SYNC_INTERVAL_MS = 30_000;
/** Same debounce as the cloud mirror. */
export const WRITE_DEBOUNCE_MS = 400;

export interface TransferdIpc {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  listen<P>(event: string, fn: (payload: P) => void): Promise<() => void>;
}

export interface TransferdPeer {
  nodeId: string;
  name: string;
  state: 'approved' | 'revoked';
  reachable: boolean | null;
  /** The roster device this peer is bound to (`node` in the sealed meta), if any. */
  deviceId?: string | null;
  /** Its key fingerprint as eight words, to compare two screens. */
  fpWords?: string[];
}
/** The first copy of the vault arriving on this empty device. */
export interface TransferdBoot { peer: string; phase: 'waiting' | 'receiving' | 'done' | 'failed' | 'cancelled'; have: number; total: number; error: string | null }
export interface TransferdPending { nodeId: string; name: string; sas: string[] }
export interface TransferdInvite { text: string; expiresAt: number }

export interface TransferdStatus {
  available: boolean;
  enabled: boolean;
  running: boolean;
  deviceName: string;
  nodeId: string | null;
  /** This device's key fingerprint (64 hex): what the roster stores as `node.fp`. */
  nodeFp?: string | null;
  fingerprint: string[];
  seedProtection: 'os-keystore' | 'file-permissions' | null;
  relays: string[];
  direct: string[];
  peers: TransferdPeer[];
  pending: TransferdPending[];
  invite: TransferdInvite | null;
  lastSync: number | null;
  lastError: string | null;
  staged: boolean;
  bootstrap?: TransferdBoot | null;
}

export interface TransferdStoreApi {
  reconcileRemote(remote: VaultFile, source: 'cloud' | 'peer'): Promise<boolean>;
  /** Calls `fn` after every local vault write. Returns a function that stops it. */
  onVaultWrite(fn: () => void): () => void;
  /** This device's PEVV roster id and name, handed to the shell when the transport is switched on. */
  device(): { id: string; name: string };
  /** True while this device holds a vault file. Without it every peer file goes to `reconcileRemote`. */
  hasFile?(): boolean;
  /** Installs a vault copy on a device that has none (the first copy from a peer; the person unlocks it as usual). */
  adoptRemote?(remote: VaultFile): Promise<boolean>;
  /** The device roster while the vault is unlocked, else null. */
  roster?(): RosterView | null;
  /** Publishes this device's node in its roster entry (a normal vault write). */
  bindDeviceNode?(node: DeviceNode): Promise<boolean>;
}

export type Lane = 'transferd' | 'cloud' | 'none';

/**
 * Which lane carries the vault right now. A reachable Transferd peer is preferred; otherwise the
 * cloud copy (when sync is on) takes over by itself, so the person is never left without a lane
 * they turned on. Pure: the UI and tests use it; the actual lanes run side by side.
 */
export function chooseLane(s: Pick<TransferdStatus, 'running' | 'peers'> | null, cloudOn: boolean): Lane {
  const peerUp = !!s?.running && s.peers.some((p) => p.state === 'approved' && p.reachable === true);
  if (peerUp) return 'transferd';
  return cloudOn ? 'cloud' : 'none';
}

interface TransferdUi { status: TransferdStatus | null }
export const useTransferd = create<TransferdUi>()(() => ({ status: null }));

let api: { ipc: TransferdIpc; store: TransferdStoreApi } | null = null;

/** For the settings section; null until `startTransferd` ran (i.e. outside the desktop app). */
export function transferdIpc(): TransferdIpc | null {
  return api?.ipc ?? null;
}

export function transferdDevice(): { id: string; name: string } | null {
  return api?.store.device() ?? null;
}

function setStatus(s: TransferdStatus): TransferdStatus {
  useTransferd.setState({ status: s });
  return s;
}

/** Ask the shell for the status (never throws). */
export async function refreshStatus(ipc: TransferdIpc): Promise<TransferdStatus | null> {
  try { return setStatus(await ipc.invoke<TransferdStatus>('transport_status')); } catch { return null; }
}

/** Set once this device took its vault from an invite, so its roster binding says `invite` rather than `roster`. */
let joinedByInvite = false;

/**
 * Take the file a peer sent (if any). A device that holds a vault merges it like any other remote copy
 * (`reconcileRemote`). A device with no vault installs it as its first copy (`adoptRemote`) and writes
 * it to the vault file; it is ciphertext, so the person then unlocks it with the master password as usual.
 */
export async function pullStaged(ipc: TransferdIpc, store: Pick<TransferdStoreApi, 'reconcileRemote' | 'hasFile' | 'adoptRemote'>): Promise<boolean> {
  let text: string | null = null;
  try { text = await ipc.invoke<string | null>('transport_take_staged'); } catch { return false; }
  const file = parseFile(text);
  if (!file) return false;
  try {
    if (store.hasFile && store.adoptRemote && !store.hasFile()) {
      const ok = await store.adoptRemote(file);
      if (ok) {
        joinedByInvite = true;
        // adoptRemote installs the page copy; the desktop file is the one the shell reads at the next start.
        try { await ipc.invoke('vault_write', { json: JSON.stringify(file), expectedRev: null }); } catch { /* the page copy is already installed */ }
      }
      return ok;
    }
    return await store.reconcileRemote(file, 'peer');
  } catch { return false; }
}

let lastRoster = '';

/**
 * Keep the shell's peers in step with the vault roster: publish this device's own node when the roster
 * lacks it (the migration over the existing lanes), then hand the shell the bound devices and the revoked
 * ids, so a revoked roster device loses its Transferd peer. Only public ids cross. Never throws.
 */
export async function syncRoster(ipc: TransferdIpc, store: Pick<TransferdStoreApi, 'roster' | 'bindDeviceNode'>, now = Date.now()): Promise<boolean> {
  try {
    const st = useTransferd.getState().status;
    let r = store.roster?.() ?? null;
    if (!r || !st?.running) return false;
    const mine = nodeToPublish(r, { running: st.running, nodeId: st.nodeId, nodeFp: st.nodeFp ?? null, relays: st.relays }, joinedByInvite ? 'invite' : 'roster', now);
    if (mine && store.bindDeviceNode) {
      try { if (await store.bindDeviceNode(mine)) r = store.roster?.() ?? r; } catch { /* retried on the next write */ }
    }
    const payload = rosterPayload(r);
    const key = JSON.stringify(payload);
    if (key === lastRoster) return false;
    setStatus(await ipc.invoke<TransferdStatus>('transport_roster_sync', { devices: payload.devices, revoked: payload.revoked }));
    lastRoster = key;
    return true;
  } catch { return false; }
}

/** Forget what was last sent (the transport was switched off or on again). */
export function resetRosterMemo(): void { lastRoster = ''; joinedByInvite = false; }

/**
 * Remove a peer: the shell stops the transport using it at once, then the existing key rotation
 * (`rotateKey`, "Also change the vault key") makes what it already holds worthless. `rotate`
 * runs only if the revoke worked. Resolves to whatever `rotate` returns.
 */
export async function revokePeer<R>(
  ipc: TransferdIpc,
  nodeId: string,
  rotate: (() => Promise<R>) | null,
  bound?: { deviceId: string; revokeDevice: (id: string) => Promise<void> } | null,
): Promise<R | null> {
  setStatus(await ipc.invoke<TransferdStatus>('transport_peer_revoke', { nodeId }));
  // A peer bound to a roster device takes that device off the roster too, so the other devices cut it off as well.
  if (bound) {
    try { await bound.revokeDevice(bound.deviceId); } catch (e) { if ((e as Error)?.message !== 'device-self') throw e; }
  }
  // One rotation for the whole removal, run here and nowhere else: the roster sync never rotates.
  return rotate ? rotate() : null;
}

/** Switch the transport on if needed, then join the device that made `invite`. Resolves to the six words. */
export async function joinFromInvite(
  ipc: TransferdIpc,
  device: { id: string; name: string } | null,
  invite: string,
): Promise<{ nodeId: string; sas: string[] }> {
  let st = useTransferd.getState().status ?? await refreshStatus(ipc);
  if (!st?.running) st = await setEnabled(ipc, true, device);
  if (!st.running) throw new Error(st.lastError ?? 'not-running');
  const r = await ipc.invoke<{ nodeId: string; sas: string[] }>('transport_join', { invite: invite.trim(), name: device?.name ?? null });
  await refreshStatus(ipc);
  return r;
}

/** Switch the transport on or off for this device. */
export async function setEnabled(ipc: TransferdIpc, enabled: boolean, device: { id: string; name: string } | null): Promise<TransferdStatus> {
  return setStatus(await ipc.invoke<TransferdStatus>('transport_enable', { enabled, deviceId: device?.id ?? null, name: device?.name ?? null }));
}

export interface StartOptions { intervalMs?: number; debounceMs?: number }

/** Wire the shell's events and the vault's writes to the lane. Resolves to a function that stops it. */
export async function startTransferd(ipc: TransferdIpc, store: TransferdStoreApi, opts: StartOptions = {}): Promise<() => void> {
  api = { ipc, store };
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;

  const running = (): boolean => !!useTransferd.getState().status?.running;
  const kick = async (): Promise<void> => {
    if (stopped || !running()) return;
    try { setStatus(await ipc.invoke<TransferdStatus>('transport_sync_now')); } catch { /* the status says why */ }
    await pullStaged(ipc, store);
    await syncRoster(ipc, store);
  };

  const offWrite = store.onVaultWrite(() => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => { timer = null; void kick(); }, opts.debounceMs ?? WRITE_DEBOUNCE_MS);
  });
  const interval = setInterval(() => { void kick(); }, opts.intervalMs ?? SYNC_INTERVAL_MS);
  const off = await ipc.listen<{ kind?: string }>(EVENT, (p) => {
    if (p?.kind === 'staged') void pullStaged(ipc, store);
    else void refreshStatus(ipc).then(() => syncRoster(ipc, store));
  });

  resetRosterMemo();
  const first = await refreshStatus(ipc);
  if (first?.running) void kick();
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    clearInterval(interval);
    offWrite();
    off();
    api = null;
    useTransferd.setState({ status: null });
  };
}
