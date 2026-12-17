/** Making the tokens the server hands out: `pv1` access tokens and JOSE ID tokens. */
import * as nc from 'node:crypto';
import { ACCESS_TTL, TOKEN_TAG, type AccessClaims, type OrgClaim } from '../shared/protocol';
import { encodeSigned } from '../shared/signed';
import type { App } from './app';
import type { JoseKey } from './keys';
import { newId, nodeSuite } from './suite';

export type NewClaims = Omit<AccessClaims, 'iss' | 'iat' | 'exp' | 'jti'>;

export function accessToken(app: App, claims: NewClaims): string {
  const now = app.now();
  const full: AccessClaims = { iss: app.config.issuer, ...claims, iat: now, exp: now + ACCESS_TTL, jti: newId() };
  const s = app.keys.signer;
  return encodeSigned(nodeSuite, s.keys, TOKEN_TAG, 'token', { kid: s.kid }, full);
}

export function orgClaims(app: App, accountId: string): OrgClaim[] {
  return app.db.all<{ id: string; name: string; role: OrgClaim['role'] }>('SELECT o.id, o.name, m.role FROM orgs o JOIN org_members m ON m.org_id = o.id WHERE m.account_id = ? ORDER BY o.name', accountId)
    .map((o) => ({
      ...o,
      teams: app.db.all<{ name: string }>('SELECT t.name FROM teams t JOIN team_members m ON m.team_id = t.id WHERE t.org_id = ? AND m.account_id = ? ORDER BY t.name', o.id, accountId).map((t) => t.name),
    }));
}

const privateKey = (k: JoseKey) => nc.createPrivateKey({ key: Buffer.from(k.pkcs8, 'base64'), format: 'der', type: 'pkcs8' });

export function signJwt(k: JoseKey, claims: Record<string, unknown>): string {
  const b = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${b({ alg: k.alg, kid: k.kid, typ: 'JWT' })}.${b(claims)}`;
  const data = Buffer.from(input);
  const key = privateKey(k);
  const sig = k.alg === 'RS256' ? nc.sign('sha256', data, key)
    : k.alg === 'ES256' ? nc.sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' })
    : nc.sign(null, data, key);
  return `${input}.${sig.toString('base64url')}`;
}

export function jwk(k: JoseKey): Record<string, unknown> {
  const pub = nc.createPublicKey(privateKey(k));
  const base = { kid: k.kid, alg: k.alg, use: 'sig' };
  if (k.alg === 'ML-DSA-65') {
    // The "AKP" key type of the JOSE ML-DSA registration: the raw public key.
    const der = pub.export({ format: 'der', type: 'spki' });
    return { ...base, kty: 'AKP', pub: der.subarray(der.length - 1952).toString('base64url') };
  }
  return { ...base, ...(pub.export({ format: 'jwk' }) as object) };
}
