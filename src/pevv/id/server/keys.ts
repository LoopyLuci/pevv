/**
 * The key file (`keys.json`, owner-only). It holds everything that must not be in the database: the hybrid identity keys, the
 * OPAQUE server setup, the data key for sealed columns, and the OpenID Connect signing keys.
 */
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import { server as opaqueServer } from '@serenity-kit/opaque';
import { b64, unb64 } from '../../bytes';
import { makeKeyEntry, type KeyEntry, type KeySet } from '../shared/keyset';
import { PROTOCOL } from '../shared/protocol';
import { fingerprint, keyId, type PrivateKeys } from '../shared/signed';
import { nodeSuite } from './suite';

export type JoseAlg = 'RS256' | 'ES256' | 'ML-DSA-65';
export interface JoseKey { kid: string; alg: JoseAlg; pkcs8: string; created: number }

export interface KeyFile {
  v: 1;
  identity: { ed: string; ml: string; entry: KeyEntry }[];
  opaqueSetup: string;
  dataKey: string;
  jose: JoseKey[];
}

function newJose(alg: JoseAlg, created: number): JoseKey {
  const pair = alg === 'RS256' ? nc.generateKeyPairSync('rsa', { modulusLength: 3072 })
    : alg === 'ES256' ? nc.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : nc.generateKeyPairSync('ml-dsa-65' as 'ed25519');
  const pkcs8 = pair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  return { kid: nc.randomBytes(9).toString('base64url'), alg, pkcs8, created };
}

function newIdentity(issuer: string, now: number, signer?: PrivateKeys): KeyFile['identity'][number] {
  const keys: PrivateKeys = { ed: nc.randomBytes(32), ml: nc.randomBytes(32) };
  return { ed: b64(keys.ed), ml: b64(keys.ml), entry: makeKeyEntry(nodeSuite, issuer, keys, now, signer) };
}

export function newKeyFile(issuer: string, now: number): KeyFile {
  return {
    v: 1,
    identity: [newIdentity(issuer, now)],
    opaqueSetup: opaqueServer.createSetup(),
    dataKey: nc.randomBytes(32).toString('base64'),
    jose: [newJose('RS256', now), newJose('ES256', now), newJose('ML-DSA-65', now)],
  };
}

export class Keys {
  constructor(public readonly file: KeyFile) {
    if (file.v !== 1 || !file.identity?.length || !file.opaqueSetup || !file.dataKey) throw new Error('not a pevv-id key file');
  }

  get dataKey(): Buffer {
    return Buffer.from(this.file.dataKey, 'base64');
  }

  /** The newest identity key: what signs now. */
  get signer(): { kid: string; keys: PrivateKeys } {
    const k = this.file.identity[this.file.identity.length - 1]!;
    return { kid: k.entry.kid, keys: { ed: unb64(k.ed), ml: unb64(k.ml) } };
  }

  keySet(issuer: string): KeySet {
    return { protocol: PROTOCOL, issuer, keys: this.file.identity.map((k) => k.entry) };
  }

  /** The fingerprint to pin: the first key, which endorses the rest. */
  get pin(): string {
    const k = this.file.identity[0]!;
    return fingerprint(nodeSuite.publicKeys({ ed: unb64(k.ed), ml: unb64(k.ml) }));
  }

  /** The newest key of each ID-token algorithm. */
  jose(alg: JoseAlg): JoseKey {
    const k = [...this.file.jose].reverse().find((j) => j.alg === alg);
    if (!k) throw new Error(`no ${alg} key`);
    return k;
  }

  /** Add a new identity key (endorsed by the current one) and new ID-token keys. Old ones stay for verification. */
  rotate(issuer: string, now: number): string {
    const next = newIdentity(issuer, now, this.signer.keys);
    this.file.identity.push(next);
    this.file.jose.push(newJose('RS256', now), newJose('ES256', now), newJose('ML-DSA-65', now));
    // Verifiers only need recent ID-token keys; identity keys stay, they are the chain.
    this.file.jose = this.file.jose.slice(-9);
    return keyId(nodeSuite.publicKeys(this.signer.keys));
  }
}

export function loadKeys(path: string): Keys {
  return new Keys(JSON.parse(fs.readFileSync(path, 'utf8')) as KeyFile);
}

/** Write atomically, readable by the owner only. */
export function saveKeys(path: string, file: KeyFile, create = false): void {
  if (create && fs.existsSync(path)) throw new Error(`${path} exists already; it is never overwritten`);
  const tmp = `${path}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(file), { mode: 0o600 });
  fs.renameSync(tmp, path);
}
