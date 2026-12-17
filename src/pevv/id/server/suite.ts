/** Server-side cryptography: Node's OpenSSL for the hybrid signature suite, AES-GCM and hashing. */
import * as nc from 'node:crypto';
import type { PrivateKeys, PublicKeys, Suite } from '../shared/signed';

// DER prefixes: PKCS#8 (seed form) and SubjectPublicKeyInfo for the two algorithms.
const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ML_PKCS8 = Buffer.from('3034020100300b060960864801650304031204228020', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const ML_SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');

const cache = new Map<string, nc.KeyObject>();
function keyObject(kind: 'ed' | 'ml', which: 'private' | 'public', raw: Uint8Array): nc.KeyObject {
  const id = `${kind}${which}${Buffer.from(raw).toString('base64')}`;
  let k = cache.get(id);
  if (!k) {
    k = which === 'private'
      ? nc.createPrivateKey({ key: Buffer.concat([kind === 'ed' ? ED_PKCS8 : ML_PKCS8, raw]), format: 'der', type: 'pkcs8' })
      : nc.createPublicKey({ key: Buffer.concat([kind === 'ed' ? ED_SPKI : ML_SPKI, raw]), format: 'der', type: 'spki' });
    if (cache.size > 2000) cache.clear();
    cache.set(id, k);
  }
  return k;
}

const rawPublic = (kind: 'ed' | 'ml', priv: Uint8Array): Uint8Array => {
  const der = nc.createPublicKey(keyObject(kind, 'private', priv)).export({ format: 'der', type: 'spki' });
  return new Uint8Array(der.subarray((kind === 'ed' ? ED_SPKI : ML_SPKI).length));
};

export const nodeSuite: Suite = {
  publicKeys: (priv: PrivateKeys): PublicKeys => ({ ed: rawPublic('ed', priv.ed), ml: rawPublic('ml', priv.ml) }),
  sign: (priv, message) => ({
    ed: new Uint8Array(nc.sign(null, message, keyObject('ed', 'private', priv.ed))),
    ml: new Uint8Array(nc.sign(null, message, keyObject('ml', 'private', priv.ml))),
  }),
  verify: (pub, message, sig) => {
    try {
      return nc.verify(null, message, keyObject('ed', 'public', pub.ed), sig.ed) && nc.verify(null, message, keyObject('ml', 'public', pub.ml), sig.ml);
    } catch {
      return false;
    }
  },
};

export const random = (n: number): Buffer => nc.randomBytes(n);
/** A 256-bit secret for a session, refresh or API token. Only its hash is stored. */
export const secret = (prefix = ''): string => prefix + nc.randomBytes(32).toString('base64url');
/** Random id for accounts, organisations, grants: never reused. */
export const newId = (): string => nc.randomBytes(16).toString('base64url');
export const sha256hex = (s: string | Uint8Array): string => nc.createHash('sha256').update(s).digest('hex');
export const sha256b64url = (s: string): string => nc.createHash('sha256').update(s).digest('base64url');

export function equalText(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && nc.timingSafeEqual(x, y);
}

/** AES-256-GCM with associated data naming where the value lives, so a sealed value cannot be moved to another row. */
export function seal(key: Buffer, plain: string, table: string, column: string, row: string): string {
  const iv = nc.randomBytes(12);
  const c = nc.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(`pevv-id/1/${table}/${column}/${row}`));
  return Buffer.concat([iv, c.update(plain, 'utf8'), c.final(), c.getAuthTag()]).toString('base64');
}

export function open(key: Buffer, sealed: string, table: string, column: string, row: string): string {
  const b = Buffer.from(sealed, 'base64');
  if (b.length < 28) throw new Error('damaged sealed value');
  const d = nc.createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  d.setAAD(Buffer.from(`pevv-id/1/${table}/${column}/${row}`));
  d.setAuthTag(b.subarray(b.length - 16));
  return Buffer.concat([d.update(b.subarray(12, b.length - 16)), d.final()]).toString('utf8');
}
