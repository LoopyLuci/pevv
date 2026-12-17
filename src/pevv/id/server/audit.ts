/** The append-only, hash-chained security log. `audit head` signs the newest entry so truncation can be shown later. */
import { utf8 } from '../../bytes';
import { b64url, unb64url } from '../../bytes';
import { signingMessage, type PublicKeys, type Suite, type PrivateKeys } from '../shared/signed';
import type { Db } from './db';
import { sha256hex } from './suite';

export interface AuditRow { id: number; ts: number; actor: string; action: string; target: string; ip: string; detail: string; hash: string }
export interface Head { id: number; hash: string; ts: number; kid: string; ed25519: string; mldsa65: string }

const link = (prev: string, r: Omit<AuditRow, 'id' | 'hash'>): string => sha256hex(JSON.stringify([prev, r.ts, r.actor, r.action, r.target, r.ip, r.detail]));

export function append(db: Db, now: number, actor: string, action: string, target = '', ip = '', detail: Record<string, unknown> = {}): void {
  const prev = db.get<{ hash: string }>('SELECT hash FROM audit ORDER BY id DESC LIMIT 1')?.hash ?? '';
  const row = { ts: now, actor, action, target, ip, detail: JSON.stringify(detail) };
  db.run('INSERT INTO audit(ts, actor, action, target, ip, detail, hash) VALUES(?,?,?,?,?,?,?)', row.ts, row.actor, row.action, row.target, row.ip, row.detail, link(prev, row));
}

const headBytes = (h: { id: number; hash: string; ts: number }) => signingMessage('audit', utf8(JSON.stringify([h.id, h.hash, h.ts])));

export function signedHead(db: Db, suite: Suite, signer: { kid: string; keys: PrivateKeys }, now: number): Head {
  const last = db.get<AuditRow>('SELECT * FROM audit ORDER BY id DESC LIMIT 1');
  const h = { id: last?.id ?? 0, hash: last?.hash ?? '', ts: now };
  const sig = suite.sign(signer.keys, headBytes(h));
  return { ...h, kid: signer.kid, ed25519: b64url(sig.ed), mldsa65: b64url(sig.ml) };
}

/** Walk the chain; with a saved head, also check it is genuine and still part of the log. Returns a problem or null. */
export function verify(db: Db, suite: Suite, keys: ReadonlyMap<string, PublicKeys>, head?: Head): string | null {
  let prev = '', expect = 1, headFound = !head || head.id === 0;
  for (const r of db.all<AuditRow>('SELECT * FROM audit ORDER BY id')) {
    if (r.id !== expect) return `entry ${expect} is missing`;
    if (link(prev, r) !== r.hash) return `entry ${r.id} has been altered`;
    if (head && r.id === head.id) headFound = r.hash === head.hash;
    prev = r.hash;
    expect += 1;
  }
  if (head) {
    const pub = keys.get(head.kid);
    if (!pub || !suite.verify(pub, headBytes(head), { ed: unb64url(head.ed25519), ml: unb64url(head.mldsa65) })) return 'the saved head is not signed by this server';
    if (!headFound) return `the log no longer contains entry ${head.id} of the saved head`;
  }
  return null;
}
