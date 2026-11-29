/** Extension worker parity: authenticator frequency, key-file unlock and revoked devices read on sync. */
import { afterEach, describe, expect, it } from 'vitest';
import { type KdfParams, PBKDF2_MIN_ITER } from '@/pevv/crypto';
import { b64, randomBytes, toBytes } from '@/pevv/bytes';
import { type EntryData, type VaultFile, emptyEntry } from '@/pevv/model';
import { type LimiterState, newTotpSecret, totpAt } from '@/pevv/totp';
import { type TrustEnv, __setDeviceMac, recordTrust, setTrustEnv, trustHolds } from '@/pevv/trust';
import * as V from '@/pevv/vault';
import { ExtVault, REVOKED_MSG } from '@/pevv/extension/core';

const kdf = (): KdfParams => ({ alg: 'pbkdf2-sha256', iter: PBKDF2_MIN_ITER, salt: b64(randomBytes(16)) });
const PW = 'correct horse battery';
const DEVICE = '11111111-2222-4333-8444-555555555555';
const T0 = Date.UTC(2030, 0, 15, 12, 0, 0);

const login = (): EntryData => ({ ...emptyEntry('login', 1), title: 'Example', site: 'https://example.com', username: 'ada', password: 'pw-1' });

/** In-memory record store, like chrome.storage.local for the worker. */
function memoryEnv(deviceId: string | null = DEVICE): TrustEnv & { rows: Map<string, string> } {
  const rows = new Map<string, string>();
  return {
    rows,
    deviceId: async () => deviceId,
    load: async (id) => rows.get(id) ?? null,
    save: async (id, raw) => { rows.set(id, raw); },
    drop: async (id) => { rows.delete(id); },
  };
}

async function installDeviceKey(): Promise<void> {
  const k = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  __setDeviceMac(async (d) => toBytes(await crypto.subtle.sign('HMAC', k, d)));
}

afterEach(() => { setTrustEnv(null); __setDeviceMac(null); });

async function makeVault(opts: { totp?: boolean; recheck?: 'login' | 'daily' | 'new-device'; usb?: 'unlock' | 'second-factor'; revoked?: string[] } = {}) {
  const { file: f0, session } = await V.createVault(PW, kdf());
  let file = f0;
  let meta = await V.readMeta(file, session);
  ({ file, meta } = await V.putEntry(file, session, meta, null, login()));
  let secret: string | null = null;
  if (opts.totp) {
    secret = newTotpSecret();
    ({ file, meta } = await V.setTotp(file, session, meta, { secret }));
  }
  if (opts.recheck) { meta = { ...meta, secondFactorRecheck: opts.recheck }; file = await V.saveMeta(file, session, meta); }
  let keyText = '';
  if (opts.usb) {
    const r = await V.addUsbKey(file, session, meta, 'blue', opts.usb);
    file = r.file; meta = r.meta; keyText = r.text;
    if (opts.usb === 'second-factor') { const q = await V.setRequireUsbKey(file, session, meta, true); file = q.file; meta = q.meta; }
  }
  if (opts.revoked) { meta = { ...meta, revokedDevices: opts.revoked }; file = await V.saveMeta(file, session, meta); }
  return { file, session, meta, secret, keyText };
}

function harness(initial: VaultFile | null, clock: { t: number }, trust = true, deviceId: string | null = DEVICE) {
  const box = { file: initial, dropped: 0 };
  const limits = new Map<string, LimiterState>();
  const vault = new ExtVault({
    readVault: async () => box.file,
    writeVault: async (f) => { box.file = f; },
    loadLimiter: async (k) => limits.get(k) ?? { fails: 0, until: 0 },
    saveLimiter: async (k, st) => { limits.set(k, st); },
    loadNever: async () => [],
    saveNever: async () => undefined,
    now: () => clock.t,
    ...(trust ? { trust: { holds: trustHolds, record: recordTrust } } : {}),
    deviceId: async () => deviceId,
    dropVault: async () => { box.file = null; box.dropped++; },
  });
  return { vault, box };
}

describe('extension: authenticator frequency', () => {
  it('daily: skips the code inside the window, asks again after it', async () => {
    setTrustEnv(memoryEnv()); await installDeviceKey();
    const { file, secret } = await makeVault({ totp: true, recheck: 'daily' });
    const clock = { t: T0 };
    const h = harness(file, clock);
    await h.vault.load();
    expect(await h.vault.unlock(PW)).toBe('second-factor');
    expect(h.vault.pending).toEqual({ totp: true, usbKey: false });
    expect(await h.vault.verifyCode(await totpAt({ secret: secret! }, clock.t))).toBe('unlocked');
    h.vault.lock();
    clock.t += 23 * 3_600_000;
    expect(await h.vault.unlock(PW)).toBe('unlocked');
    h.vault.lock();
    clock.t += 2 * 3_600_000; // 25 h after the code
    expect(await h.vault.unlock(PW)).toBe('second-factor');
  });

  it('every login always asks, and so does a device with no id or no device key', async () => {
    setTrustEnv(memoryEnv()); await installDeviceKey();
    const a = await makeVault({ totp: true, recheck: 'login' });
    const clock = { t: T0 };
    const h = harness(a.file, clock);
    await h.vault.load();
    await h.vault.unlock(PW);
    await h.vault.verifyCode(await totpAt({ secret: a.secret! }, clock.t));
    h.vault.lock();
    expect(await h.vault.unlock(PW)).toBe('second-factor');

    setTrustEnv(memoryEnv(null));
    const b = await makeVault({ totp: true, recheck: 'new-device' });
    const h2 = harness(b.file, clock);
    await h2.vault.load();
    await h2.vault.unlock(PW);
    await h2.vault.verifyCode(await totpAt({ secret: b.secret! }, clock.t));
    h2.vault.lock();
    expect(await h2.vault.unlock(PW)).toBe('second-factor');
  });

  it('a new trust epoch (password change, revoked device, new authenticator) asks again', async () => {
    const env = memoryEnv(); setTrustEnv(env); await installDeviceKey();
    const { file, session, meta, secret } = await makeVault({ totp: true, recheck: 'new-device' });
    const clock = { t: T0 };
    const h = harness(file, clock);
    await h.vault.load();
    await h.vault.unlock(PW);
    await h.vault.verifyCode(await totpAt({ secret: secret! }, clock.t));
    h.vault.lock();
    expect(await h.vault.unlock(PW)).toBe('unlocked');
    h.vault.lock();
    // The vault screen revoked another device: the sealed meta now carries a new trust epoch.
    const bumped = await V.saveMeta(h.box.file!, session, { ...(await V.readMeta(h.box.file!, session)), trustEpoch: (meta.trustEpoch ?? 0) + 1 });
    h.box.file = bumped;
    expect(await h.vault.unlock(PW)).toBe('second-factor');
  });
});

describe('extension: key files', () => {
  it('a key file unlocks the vault by itself; a wrong one is refused', async () => {
    const { file, keyText } = await makeVault({ usb: 'unlock' });
    const other = await makeVault({ usb: 'unlock' });
    const h = harness(file, { t: T0 }, false);
    await h.vault.load();
    await expect(h.vault.unlockKeyFile(other.keyText)).rejects.toThrow();
    expect(h.vault.status).toBe('locked');
    await expect(h.vault.unlockKeyFile('not a key file')).rejects.toThrow(/not a PEVV key file/);
    expect(await h.vault.unlockKeyFile(keyText)).toBe('unlocked');
    expect(h.vault.matches('https://example.com')).toHaveLength(1);
  });

  it('a vault that requires a key file after the password stays closed until it is given', async () => {
    const { file, keyText } = await makeVault({ usb: 'second-factor' });
    const other = await makeVault({ usb: 'second-factor' });
    const h = harness(file, { t: T0 }, false);
    await h.vault.load();
    expect(await h.vault.unlock(PW)).toBe('second-factor');
    expect(h.vault.pending).toEqual({ totp: false, usbKey: true });
    expect(h.vault.matches('https://example.com')).toEqual([]);
    await expect(h.vault.verifyKeyFile(other.keyText)).rejects.toThrow(/not one this vault accepts/);
    expect(h.vault.status).toBe('second-factor');
    expect(await h.vault.verifyKeyFile(keyText)).toBe('unlocked');
    expect(h.vault.matches('https://example.com')).toHaveLength(1);
  });
});

describe('extension: revoked devices', () => {
  it('refuses to unlock a copy this browser was removed from, and drops it', async () => {
    const { file } = await makeVault({ revoked: [DEVICE] });
    const h = harness(file, { t: T0 }, false);
    await h.vault.load();
    await expect(h.vault.unlock(PW)).rejects.toThrow(REVOKED_MSG);
    expect(h.vault.status).toBe('none');
    expect(h.box.dropped).toBe(1);
    expect(h.vault.blocked).toBe(REVOKED_MSG);
  });

  it('a revoke that arrives with a sync locks the open vault at once', async () => {
    const { file, session } = await makeVault();
    const h = harness(file, { t: T0 }, false);
    await h.vault.load();
    await h.vault.unlock(PW);
    expect(h.vault.status).toBe('unlocked');
    const meta = await V.readMeta(file, session);
    const synced = await V.saveMeta(file, session, { ...meta, revokedDevices: [DEVICE] });
    await h.vault.external(synced);
    expect(h.vault.status).toBe('none');
    expect(h.vault.matches('https://example.com')).toEqual([]);
    expect(h.box.dropped).toBe(1);
  });

  it('another device being revoked changes nothing, and without a device id nothing can be checked', async () => {
    const { file, session } = await makeVault();
    const h = harness(file, { t: T0 }, false);
    await h.vault.load();
    await h.vault.unlock(PW);
    const meta = await V.readMeta(file, session);
    await h.vault.external(await V.saveMeta(file, session, { ...meta, revokedDevices: ['someone-else-entirely'] }));
    expect(h.vault.status).toBe('unlocked');
    const h2 = harness(await V.saveMeta(file, session, { ...meta, revokedDevices: [DEVICE] }), { t: T0 }, false, null);
    await h2.vault.load();
    expect(await h2.vault.unlock(PW)).toBe('unlocked');
  });
});
