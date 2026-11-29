/** Feature parity: the vectors in tests/shared are run by this file and by the Android unit tests (ParityTest.kt). */
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ARGON2_MIN } from '@/pevv/crypto';
import { COMMON_PASSWORDS } from '@/pevv/words';
import { strength } from '@/pevv/gen';
import { type Entry, reuseGroups } from '@/pevv/model';
import { CSV_EXPORT_HEADER, exportCsv, importCsv, parseCsv, watchtower } from '@/pevv/extra';
import { asTheme, resolveTheme } from '@/pevv/host/theme';
import * as S from '@/pevv/store';
import { type Recheck, trustFresh } from '@/pevv/trust';

const shared = <T>(name: string): T => JSON.parse(readFileSync(`tests/shared/${name}.json`, 'utf8')) as T;
const fast = async () => ({ alg: 'argon2id' as const, ...ARGON2_MIN, salt: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))) });
const PW = 'my long master password';

interface HealthVectors {
  now: number;
  strength: { password: string; score: number; bits: number; common: boolean; warnings: string[] }[];
  cases: { name: string; entries: Entry[]; expected: Record<string, unknown> }[];
}

describe('shared health vectors', () => {
  const v = shared<HealthVectors>('health');
  it('scores passwords', () => {
    for (const s of v.strength) {
      const got = strength(s.password);
      expect({ pw: s.password, score: got.score, bits: got.bits, common: got.common, warnings: got.warnings }).toEqual({ pw: s.password, score: s.score, bits: s.bits, common: s.common, warnings: s.warnings });
    }
  });
  it('finds weak, reused, old and no-second-factor items', () => {
    for (const c of v.cases) {
      const w = watchtower(c.entries, reuseGroups(c.entries), v.now);
      const ids = (l: Entry[]) => l.map((e) => e.id);
      expect({ name: c.name, weak: ids(w.weak), common: ids(w.common), reused: ids(w.reused), old: ids(w.old), insecure: ids(w.insecure), duplicates: ids(w.duplicates), no2fa: ids(w.no2fa), cardsExpired: ids(w.cardsExpired), cardsSoon: ids(w.cardsSoon), cardsInvalid: ids(w.cardsInvalid), sshUnprotected: ids(w.sshUnprotected), score: w.score })
        .toEqual({ name: c.name, ...c.expected });
    }
  });
  it('the Android common-password list is the same as the TypeScript one', () => {
    const asset = readFileSync('android/app/src/main/assets/common_passwords.txt', 'utf8').split('\n').filter((l) => l !== '');
    expect(asset).toEqual([...COMMON_PASSWORDS]);
  });
});

describe('shared CSV export vectors', () => {
  const v = shared<{ entries: Entry[]; expected: string }>('csv-export');
  it('writes the expected file', () => { expect(exportCsv(v.entries)).toBe(v.expected); });
  it('leaves passkeys out and reads back as logins and notes', () => {
    expect(v.expected).not.toContain('x.example');
    const rows = parseCsv(v.expected);
    expect(rows[0]!.join(',')).toBe(CSV_EXPORT_HEADER);
    const back = importCsv(v.expected);
    expect(back.source).toBe('bitwarden');
    expect(back.entries.find((e) => e.title === 'Mail')).toMatchObject({ type: 'login', username: 'ada', password: 'p,w"1', totp: 'JBSWY3DPEHPK3PXP', folder: 'Personal', favorite: true });
    expect(back.entries.find((e) => e.title === 'Stripe')?.notes).toContain('Key: sk_live_1');
  });
});

describe('plain CSV export from the store', () => {
  beforeEach(() => { localStorage.clear(); S.__resetForTests(); S.__setKdfFactory(fast); });
  afterEach(() => S.__resetForTests());
  it('needs the master password every time and records the export', async () => {
    await S.createVault(PW);
    await S.saveEntry(null, { type: 'login', title: 'Bank', site: 'https://bank.example', username: 'me', password: 'S3cret-pass-1234!' });
    await S.reauthPassword(PW); // a fresh re-authentication window does not replace the password
    await expect(S.exportPlainCsv('not the password at all')).rejects.toThrow();
    const csv = await S.exportPlainCsv(PW);
    expect(csv).toContain('Bank,');
    expect(csv).toContain('S3cret-pass-1234!');
    expect(S.usePevv.getState().audit.some((r) => r.ev === 'export-csv')).toBe(true);
  });
});

describe('theme choice', () => {
  it('resolves system, light and dark', () => {
    expect(resolveTheme('system', true)).toBe('dark');
    expect(resolveTheme('system', false)).toBe('light');
    expect(resolveTheme('light', true)).toBe('light');
    expect(resolveTheme('dark', false)).toBe('dark');
    expect(asTheme('purple')).toBe('system');
    expect(asTheme('dark')).toBe('dark');
  });
});

describe('shared trust vectors', () => {
  const v = shared<{ now: number; cases: { freq: Recheck; verifiedAt: number; fresh: boolean; note: string }[] }>('trust');
  it('decides freshness like the Android client', () => {
    for (const c of v.cases) expect(trustFresh(c.freq, c.verifiedAt, v.now), c.note).toBe(c.fresh);
  });
});
