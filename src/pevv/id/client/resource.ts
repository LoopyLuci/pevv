/**
 * For a resource server (DevPlat, an API, a queue): accept PEVV ID tokens.
 *
 * It pins the issuer's key fingerprint, so a stolen TLS certificate or a swapped server cannot mint tokens. Offline
 * verification does not see a revocation until the token expires (10 minutes); use `introspect` where that matters, and
 * for `pvt_` API tokens, which only the server can read.
 */
import { b64url, utf8 } from '../../bytes';
import { trustedKeys, type KeySet } from '../shared/keyset';
import { nobleSuite } from '../shared/noble';
import type { AccessClaims } from '../shared/protocol';
import { parseSigned, SignedError, type PublicKeys, type Suite } from '../shared/signed';
import { verifyAccessToken } from '../shared/token';
import { IdError, normalIssuer, readReply, type Fetch } from './http';

export interface Introspection extends Partial<AccessClaims> { active: boolean; username?: string; token_type?: string }

const KEY_CACHE_SECONDS = 3600;
const REFETCH_FLOOR_SECONDS = 60;

export class ResourceServer {
  readonly issuer: string;
  private readonly audience: string;
  private readonly pins: string[];
  private readonly secret: string;
  private readonly send: Fetch;
  private readonly suite: Suite;
  private readonly now: () => number;
  private keys = new Map<string, PublicKeys>();
  private fetched = 0;

  constructor(o: { issuer: string; audience: string; pins: string[]; secret?: string; fetch?: Fetch; suite?: Suite; now?: () => number }) {
    this.issuer = normalIssuer(o.issuer);
    this.audience = o.audience;
    if (!o.pins.length) throw new IdError(0, 'no-pin', 'give the server key fingerprint to trust');
    this.pins = o.pins;
    this.secret = o.secret ?? '';
    this.send = o.fetch ?? ((url, init) => fetch(url, init));
    this.suite = o.suite ?? nobleSuite;
    this.now = o.now ?? (() => Math.floor(Date.now() / 1000));
  }

  private async refresh(): Promise<void> {
    const set = await readReply<KeySet>(await this.send(`${this.issuer}/.well-known/pevv-id`, { redirect: 'error' }));
    const keys = trustedKeys(this.suite, set, this.issuer, this.pins);
    if (!keys.size) throw new IdError(0, 'untrusted-server', 'the server does not hold the pinned key');
    this.keys = keys;
    this.fetched = this.now();
  }

  /** The claims of a `pv1` token made for this resource server; throws if it must be refused. */
  async verify(token: string): Promise<AccessClaims> {
    const kid = parseSigned(token, 'pv1', 'token').header.kid ?? '';
    const age = this.now() - this.fetched;
    // A new key appears after a rotation; an unknown id is worth one look, not one per request.
    if (!this.keys.size || age > KEY_CACHE_SECONDS || (!this.keys.has(kid) && age >= REFETCH_FLOOR_SECONDS)) await this.refresh();
    return verifyAccessToken(this.suite, this.keys, token, { issuer: this.issuer, audience: this.audience, now: this.now() });
  }

  /** Ask the server whether a token (`pv1` or `pvt_`) is good right now. */
  async introspect(token: string): Promise<Introspection> {
    if (!this.secret) throw new IdError(0, 'no-secret', 'introspection needs the audience secret');
    const basic = b64url(utf8(`${encodeURIComponent(this.audience)}:${encodeURIComponent(this.secret)}`)).replace(/-/g, '+').replace(/_/g, '/');
    const r = await this.send(`${this.issuer}/oauth/introspect`, {
      method: 'POST', redirect: 'error',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${basic}${'='.repeat((4 - (basic.length % 4)) % 4)}` },
      body: new URLSearchParams({ token }).toString(),
    });
    return readReply<Introspection>(r);
  }
}

export { SignedError };
