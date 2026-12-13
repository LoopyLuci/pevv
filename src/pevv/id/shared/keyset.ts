/**
 * The server's signing keys as published at `/.well-known/pevv-id`, and how a client decides which to trust: it pins one
 * fingerprint; a key is trusted if it is pinned or endorsed (signed) by a trusted key. Rotation therefore breaks no pin.
 */
import { b64url, unb64url, utf8 } from '../../bytes';
import { PROTOCOL } from './protocol';
import { fingerprint, keyId, signingMessage, type PrivateKeys, type PublicKeys, type Suite } from './signed';

export interface KeyEntry {
  kid: string;
  ed25519: string;
  mldsa65: string;
  created: number;
  endorsement?: { kid: string; ed25519: string; mldsa65: string };
}

export interface KeySet { protocol: string; issuer: string; keys: KeyEntry[] }

export const publicOf = (k: KeyEntry): PublicKeys => ({ ed: unb64url(k.ed25519), ml: unb64url(k.mldsa65) });

const endorsed = (issuer: string, k: KeyEntry) => signingMessage('keyset', utf8(JSON.stringify([issuer, k.kid, k.ed25519, k.mldsa65, k.created])));

export function makeKeyEntry(suite: Suite, issuer: string, keys: PrivateKeys, created: number, signer?: PrivateKeys): KeyEntry {
  const pub = suite.publicKeys(keys);
  const entry: KeyEntry = { kid: keyId(pub), ed25519: b64url(pub.ed), mldsa65: b64url(pub.ml), created };
  if (signer) {
    const sig = suite.sign(signer, endorsed(issuer, entry));
    entry.endorsement = { kid: keyId(suite.publicKeys(signer)), ed25519: b64url(sig.ed), mldsa65: b64url(sig.ml) };
  }
  return entry;
}

/** The trusted keys of `set`, by key id. Empty if none of the pins is in it. */
export function trustedKeys(suite: Suite, set: KeySet, issuer: string, pins: readonly string[]): Map<string, PublicKeys> {
  const out = new Map<string, PublicKeys>();
  if (set.protocol !== PROTOCOL || set.issuer !== issuer || !Array.isArray(set.keys)) return out;
  const wanted = new Set(pins.map((p) => p.toLowerCase()));
  const usable: { k: KeyEntry; pub: PublicKeys }[] = [];
  for (const k of set.keys.slice(0, 32)) {
    try {
      const pub = publicOf(k);
      // The key id is derived, never taken on trust: a key cannot pose under another's id.
      if (keyId(pub) === k.kid) usable.push({ k, pub });
    } catch { /* skip a damaged entry */ }
  }
  for (const { k, pub } of usable) if (wanted.has(fingerprint(pub))) out.set(k.kid, pub);
  for (let added = true; added; ) {
    added = false;
    for (const { k, pub } of usable) {
      const e = k.endorsement;
      const signer = e && out.get(e.kid);
      if (out.has(k.kid) || !e || !signer) continue;
      try {
        if (suite.verify(signer, endorsed(issuer, k), { ed: unb64url(e.ed25519), ml: unb64url(e.mldsa65) })) { out.set(k.kid, pub); added = true; }
      } catch { /* a damaged endorsement trusts nothing */ }
    }
  }
  return out;
}
