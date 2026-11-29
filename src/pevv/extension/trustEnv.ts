/**
 * Where the extension keeps the "passed the authenticator on this device" record (see ../trust.ts): chrome.storage.local,
 * so the service worker (no localStorage) and the vault screen share one record. The record is only a time and a MAC
 * that needs the vault key and a non-extractable device key; it is no secret.
 */
import type { TrustEnv } from '../trust';
import { STORE } from './protocol';

/** The roster id of this browser, written by the vault screen (seedPage). Null before the screen ever ran. */
export async function readDeviceId(): Promise<string | null> {
  const v = (await chrome.storage.local.get(STORE.deviceId))[STORE.deviceId];
  return typeof v === 'string' && v.length >= 16 ? v : null;
}

type Records = Record<string, string>;

async function records(): Promise<Records> {
  return ((await chrome.storage.local.get(STORE.trust))[STORE.trust] ?? {}) as Records;
}

export const extTrustEnv: TrustEnv = {
  deviceId: readDeviceId,
  load: async (vaultId) => records().then((all) => (typeof all[vaultId] === 'string' ? all[vaultId]! : null)),
  save: async (vaultId, raw) => { await chrome.storage.local.set({ [STORE.trust]: { ...(await records()), [vaultId]: raw } }); },
  drop: async (vaultId) => {
    const all = await records();
    delete all[vaultId];
    await chrome.storage.local.set({ [STORE.trust]: all });
  },
};
