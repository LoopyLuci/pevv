/** The hybrid suite with `@noble` primitives, for browsers and programs. noble-post-quantum is not independently audited. */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '../../bytes';
import type { PrivateKeys, Suite } from './signed';

export const nobleSuite: Suite = {
  publicKeys: (priv) => ({ ed: ed25519.getPublicKey(priv.ed), ml: ml_dsa65.keygen(priv.ml).publicKey }),
  sign: (priv, message) => ({ ed: ed25519.sign(message, priv.ed), ml: ml_dsa65.sign(message, ml_dsa65.keygen(priv.ml).secretKey) }),
  verify: (pub, message, sig) => {
    try {
      // zip215: false = strict RFC 8032 verification, as OpenSSL and ed25519-dalek's verify_strict do.
      return ed25519.verify(sig.ed, message, pub.ed, { zip215: false }) && ml_dsa65.verify(sig.ml, message, pub.ml);
    } catch {
      return false;
    }
  },
};

export const newPrivateKeys = (): PrivateKeys => ({ ed: randomBytes(32), ml: randomBytes(32) });
