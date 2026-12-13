/** Verify a `pv1` access token offline, as a resource server does. */
import { SKEW, TOKEN_TAG, type AccessClaims } from './protocol';
import { parseSigned, SignedError, verifyParsed, type PublicKeys, type Suite } from './signed';

export interface Expectation {
  /** The issuer URL this resource server trusts. */
  issuer: string;
  /** This resource server's own identifier. */
  audience: string;
  /** Unix seconds; defaults to now. */
  now?: number;
}

export function verifyAccessToken(suite: Suite, keys: ReadonlyMap<string, PublicKeys>, token: string, expect: Expectation): AccessClaims {
  const parsed = parseSigned<AccessClaims>(token, TOKEN_TAG, 'token');
  const pub = parsed.header.kid ? keys.get(parsed.header.kid) : undefined;
  if (!pub) throw new SignedError('unknown-key', 'signed with a key that is not trusted');
  const c = verifyParsed(suite, pub, parsed);
  const now = expect.now ?? Math.floor(Date.now() / 1000);
  if (c.iss !== expect.issuer) throw new SignedError('claims', 'from another issuer');
  if (c.aud !== expect.audience) throw new SignedError('claims', 'made for another audience');
  if (!(typeof c.exp === 'number' && c.exp > now - SKEW)) throw new SignedError('claims', 'expired');
  if (!(typeof c.iat === 'number' && c.iat <= now + SKEW)) throw new SignedError('claims', 'issued in the future');
  if (typeof c.sub !== 'string' || !c.sub || typeof c.scope !== 'string') throw new SignedError('claims', 'incomplete');
  return c;
}
