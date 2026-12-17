// @vitest-environment node
/**
 * Golden vectors shared with the Rust crate (clients/rust/pevv-id/tests/vectors.json): what @noble signs, OpenSSL and
 * RustCrypto must accept. Regenerate with `PEVV_ID_WRITE_VECTORS=1`; the keys in them are for tests only.
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { makeKeyEntry, trustedKeys, type KeySet } from '@/pevv/id/shared/keyset';
import { nobleSuite } from '@/pevv/id/shared/noble';
import { PROTOCOL, TOKEN_TAG, type AccessClaims } from '@/pevv/id/shared/protocol';
import { encodeSigned, fingerprint, type PrivateKeys } from '@/pevv/id/shared/signed';
import { verifyAccessToken } from '@/pevv/id/shared/token';
import { nodeSuite } from '@/pevv/id/server/suite';
import { NODE_OK } from './pevv.id.harness';

const FILE = path.resolve('clients/rust/pevv-id/tests/vectors.json');
const ISSUER = 'https://id.example.test';
const AUDIENCE = 'https://git.example.test';
const NOW = 1_900_000_000;

const seeds = (n: number): PrivateKeys => ({ ed: new Uint8Array(32).fill(n), ml: new Uint8Array(32).fill(n + 1) });
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64url');

interface Vectors {
  issuer: string; audience: string; now: number; pin: string;
  seeds: { ed: string; ml: string; ed25519: string; mldsa65: string; fingerprint: string };
  keySet: KeySet; token: string; rotatedToken: string; unendorsedToken: string; claims: AccessClaims;
}

function build(): Vectors {
  const first = seeds(1), second = seeds(3), stranger = seeds(5);
  const a = makeKeyEntry(nobleSuite, ISSUER, first, NOW - 1000);
  const b = makeKeyEntry(nobleSuite, ISSUER, second, NOW - 500, first);
  // Signed by a key the pin does not lead to.
  const c = makeKeyEntry(nobleSuite, ISSUER, stranger, NOW - 100, seeds(7));
  const claims: AccessClaims = { iss: ISSUER, sub: 'test-account-id', name: 'alice', aud: AUDIENCE, scope: 'repo:read repo:write', iat: NOW, exp: NOW + 600, jti: 'test-jti-0000000000000', kind: 'user', device: 'test-device' };
  const token = (keys: PrivateKeys, kid: string) => encodeSigned(nobleSuite, keys, TOKEN_TAG, 'token', { kid }, claims);
  const pub = nobleSuite.publicKeys(first);
  return {
    issuer: ISSUER, audience: AUDIENCE, now: NOW, pin: fingerprint(pub),
    seeds: { ed: b64(first.ed), ml: b64(first.ml), ed25519: b64(pub.ed), mldsa65: b64(pub.ml), fingerprint: fingerprint(pub) },
    keySet: { protocol: PROTOCOL, issuer: ISSUER, keys: [a, b, c] },
    token: token(first, a.kid), rotatedToken: token(second, b.kid), unendorsedToken: token(stranger, c.kid), claims,
  };
}

describe.skipIf(!NODE_OK)('golden vectors', () => {
  if (process.env.PEVV_ID_WRITE_VECTORS === '1') fs.writeFileSync(FILE, `${JSON.stringify(build(), null, 1)}\n`);
  const v = JSON.parse(fs.readFileSync(FILE, 'utf8')) as Vectors;

  it.each([['noble', nobleSuite], ['OpenSSL', nodeSuite]] as const)('%s reads them the same way', (_name, suite) => {
    const keys = trustedKeys(suite, v.keySet, v.issuer, [v.pin]);
    expect(keys.size).toBe(2);
    const expectation = { issuer: v.issuer, audience: v.audience, now: v.now };
    expect(verifyAccessToken(suite, keys, v.token, expectation)).toEqual(v.claims);
    expect(verifyAccessToken(suite, keys, v.rotatedToken, expectation)).toEqual(v.claims);
    expect(() => verifyAccessToken(suite, keys, v.unendorsedToken, expectation)).toThrow(/not trusted/);
    const k = suite.publicKeys({ ed: new Uint8Array(Buffer.from(v.seeds.ed, 'base64url')), ml: new Uint8Array(Buffer.from(v.seeds.ml, 'base64url')) });
    expect(fingerprint(k)).toBe(v.seeds.fingerprint);
  });
});
