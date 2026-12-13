/**
 * PEVV ID names and limits shared by the server and every client (docs/IDENTITY.md).
 * A change to any format gets a new name: nothing is negotiated.
 */
export const PROTOCOL = 'pevv-id/1';
export const SUITE = 'Ed25519+ML-DSA-65';

export const TOKEN_TAG = 'pv1';
export const ASSERTION_TAG = 'pa1';
export const ENROL_TAG = 'pe1';

export const GRANT_ASSERTION = 'urn:pevv:grant-type:assertion';
export const GRANT_DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';

/** Access token lifetime and the longest an assertion may live, in seconds. */
export const ACCESS_TTL = 600;
export const ASSERTION_TTL = 60;
/** Clock difference tolerated between parties, in seconds. */
export const SKEW = 60;

export type SignPurpose = 'token' | 'assertion' | 'enrol' | 'keyset' | 'audit';

export interface OrgClaim { id: string; name: string; role: 'owner' | 'admin' | 'member'; teams: string[] }

/** Claims of a `pv1` access token. A resource server keys its records on (iss, sub), never on `name`. */
export interface AccessClaims {
  iss: string;
  sub: string;
  name: string;
  aud: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
  kind: 'user' | 'service';
  device?: string;
  orgs?: OrgClaim[];
  /** The OpenID Connect grant this came from, so revoking it shows at introspection. */
  gid?: string;
}

/** Claims of a `pa1` assertion a device or service signs to ask for a token. */
export interface AssertionClaims {
  iss: string;
  sub: string;
  aud: string;
  resource: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
}

/** Claims of a `pe1` enrolment request, signed with the key being enrolled. */
export interface EnrolClaims {
  issuer: string;
  name: string;
  ed25519: string;
  mldsa65: string;
  audience: string;
  scope: string;
  /** Loopback port on the requesting machine; absent for the typed-code flow. */
  port?: number;
  iat: number;
  nonce: string;
}
