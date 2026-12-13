/**
 * Hybrid signed objects: `tag.b64url(header).b64url(claims).b64url(ed25519).b64url(mldsa)`.
 *
 * Both signatures cover `"pevv-id/1/" purpose 0x00 "tag.header.claims"` and both must verify. There is no algorithm
 * negotiation: a header naming anything but the one suite is refused. The signature primitives are passed in (`Suite`),
 * so the server can use OpenSSL (server/suite.ts) and clients noble (shared/noble.ts).
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { b64url, concat, fromUtf8, unb64url, utf8, type Bytes } from '../../bytes';
import { PROTOCOL, SUITE, type SignPurpose } from './protocol';

export const ED_PUBLIC = 32;
export const ML_PUBLIC = 1952;
export const ED_SIG = 64;
export const ML_SIG = 3309;

/** Two 32-byte seeds. */
export interface PrivateKeys { ed: Uint8Array; ml: Uint8Array }
export interface PublicKeys { ed: Uint8Array; ml: Uint8Array }
export interface Signature { ed: Uint8Array; ml: Uint8Array }

export interface Suite {
  publicKeys(priv: PrivateKeys): PublicKeys;
  sign(priv: PrivateKeys, message: Uint8Array): Signature;
  /** True only if **both** signatures verify. Never throws. */
  verify(pub: PublicKeys, message: Uint8Array, sig: Signature): boolean;
}

export function signingMessage(purpose: SignPurpose, body: Uint8Array): Bytes {
  return concat(utf8(`${PROTOCOL}/${purpose}`), new Uint8Array(1), body);
}

/** SHA-256 of the two public keys, hex. */
export function fingerprint(pub: PublicKeys): string {
  return Array.from(sha256(concat(pub.ed, pub.ml)), (b) => b.toString(16).padStart(2, '0')).join('');
}

export const keyId = (pub: PublicKeys): string => fingerprint(pub).slice(0, 16);

export function encodeSigned(suite: Suite, priv: PrivateKeys, tag: string, purpose: SignPurpose, header: Record<string, unknown>, claims: unknown): string {
  const head = b64url(utf8(JSON.stringify({ ...header, suite: SUITE })));
  const body = `${tag}.${head}.${b64url(utf8(JSON.stringify(claims)))}`;
  const sig = suite.sign(priv, signingMessage(purpose, utf8(body)));
  return `${body}.${b64url(sig.ed)}.${b64url(sig.ml)}`;
}

export class SignedError extends Error {
  constructor(public readonly code: 'malformed' | 'suite' | 'signature' | 'unknown-key' | 'claims', message: string) {
    super(message);
    this.name = 'SignedError';
  }
}

export interface Parsed<T> {
  header: { kid?: string; suite: string };
  claims: T;
  message: Bytes;
  sig: Signature;
}

/** Split and decode without verifying: the caller picks the key from the header, then calls [`verifyParsed`]. */
export function parseSigned<T>(token: string, tag: string, purpose: SignPurpose): Parsed<T> {
  if (token.length > 16_384) throw new SignedError('malformed', 'too long');
  const parts = token.split('.');
  if (parts.length !== 5 || parts[0] !== tag || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) throw new SignedError('malformed', 'not a signed object of this kind');
  let header: Parsed<T>['header'];
  let claims: T;
  let sig: Signature;
  try {
    header = JSON.parse(fromUtf8(unb64url(parts[1]!))) as Parsed<T>['header'];
    claims = JSON.parse(fromUtf8(unb64url(parts[2]!))) as T;
    sig = { ed: unb64url(parts[3]!), ml: unb64url(parts[4]!) };
  } catch {
    throw new SignedError('malformed', 'cannot be decoded');
  }
  if (!header || typeof header !== 'object' || !claims || typeof claims !== 'object') throw new SignedError('malformed', 'cannot be decoded');
  if (header.suite !== SUITE) throw new SignedError('suite', 'unsupported signature suite');
  if (sig.ed.length !== ED_SIG || sig.ml.length !== ML_SIG) throw new SignedError('signature', 'signature is incomplete');
  return { header, claims, message: signingMessage(purpose, utf8(parts.slice(0, 3).join('.'))), sig };
}

export function verifyParsed<T>(suite: Suite, pub: PublicKeys, p: Parsed<T>): T {
  if (pub.ed.length !== ED_PUBLIC || pub.ml.length !== ML_PUBLIC) throw new SignedError('unknown-key', 'bad public key');
  if (!suite.verify(pub, p.message, p.sig)) throw new SignedError('signature', 'signature does not verify');
  return p.claims;
}
