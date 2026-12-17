/**
 * Machine identity: a device or service holds a hybrid key pair, and gets short-lived access tokens by signing an
 * assertion. No password or long-lived secret is sent anywhere.
 */
import { b64url, randomBytes } from '../../bytes';
import { ASSERTION_TAG, ASSERTION_TTL, ENROL_TAG, GRANT_ASSERTION, GRANT_DEVICE_CODE, type AssertionClaims, type EnrolClaims } from '../shared/protocol';
import { newPrivateKeys, nobleSuite } from '../shared/noble';
import { encodeSigned, fingerprint, type PrivateKeys, type Suite } from '../shared/signed';
import { normalIssuer, readReply, type Fetch } from './http';

export { newPrivateKeys };

export interface Enrolment {
  deviceCode: string;
  /** To be typed on the approval page (no browser on this machine). */
  userCode?: string;
  /** To be opened in a browser on this machine. */
  approveUri?: string;
  verificationUri: string;
  interval: number;
  expiresIn: number;
}

export interface AccessToken { accessToken: string; expiresIn: number; scope: string; name: string }

export class MachineClient {
  readonly issuer: string;
  private readonly send: Fetch;
  private readonly suite: Suite;
  private readonly now: () => number;

  constructor(o: { issuer: string; fetch?: Fetch; suite?: Suite; now?: () => number }) {
    this.issuer = normalIssuer(o.issuer);
    this.send = o.fetch ?? ((url, init) => fetch(url, init));
    this.suite = o.suite ?? nobleSuite;
    this.now = o.now ?? (() => Math.floor(Date.now() / 1000));
  }

  /** The public half of a key pair, as the server's "add a service" form wants it. */
  publicKeys(keys: PrivateKeys): { ed25519: string; mldsa65: string; fingerprint: string } {
    const p = this.suite.publicKeys(keys);
    return { ed25519: b64url(p.ed), mldsa65: b64url(p.ml), fingerprint: fingerprint(p) };
  }

  private async form<T>(path: string, body: Record<string, string>): Promise<T> {
    const r = await this.send(`${this.issuer}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(body).toString(), redirect: 'error',
    });
    return readReply<T>(r);
  }

  /** Ask to enrol this key for `audience`. A signed-in user then approves it in a browser. */
  async startEnrolment(keys: PrivateKeys, o: { name: string; audience: string; scope: string; port?: number }): Promise<Enrolment> {
    const pub = this.publicKeys(keys);
    const claims: EnrolClaims = {
      issuer: this.issuer, name: o.name, ed25519: pub.ed25519, mldsa65: pub.mldsa65, audience: o.audience, scope: o.scope,
      ...(o.port ? { port: o.port } : {}), iat: this.now(), nonce: b64url(randomBytes(16)),
    };
    const request = encodeSigned(this.suite, keys, ENROL_TAG, 'enrol', {}, claims);
    const r = await this.form<{ device_code: string; user_code?: string; approve_uri?: string; verification_uri: string; interval: number; expires_in: number }>('/oauth/device_authorization', { request });
    return {
      deviceCode: r.device_code, verificationUri: r.verification_uri, interval: r.interval, expiresIn: r.expires_in,
      ...(r.user_code ? { userCode: r.user_code } : {}), ...(r.approve_uri ? { approveUri: r.approve_uri } : {}),
    };
  }

  /** One signed statement, good for a minute and for one use. */
  assertion(keys: PrivateKeys, o: { subject: string; resource: string; scope?: string }): string {
    const iat = this.now();
    const claims: AssertionClaims = {
      iss: o.subject, sub: o.subject, aud: `${this.issuer}/oauth/token`, resource: o.resource, scope: o.scope ?? '',
      iat, exp: iat + ASSERTION_TTL, jti: b64url(randomBytes(16)),
    };
    return encodeSigned(this.suite, keys, ASSERTION_TAG, 'assertion', {}, claims);
  }

  /** Collect an enrolment once approved. Throws `authorization_pending` until then. */
  async collect(keys: PrivateKeys, o: { deviceCode: string; resource: string; scope?: string; activation?: string }): Promise<AccessToken & { deviceId: string }> {
    const r = await this.form<{ device_id: string; access_token: string; expires_in: number; scope: string; name: string }>('/oauth/token', {
      grant_type: GRANT_DEVICE_CODE, device_code: o.deviceCode,
      // Before there is a device id, the key speaks for itself.
      assertion: this.assertion(keys, { subject: this.publicKeys(keys).fingerprint, resource: o.resource, ...(o.scope ? { scope: o.scope } : {}) }),
      ...(o.activation ? { activation: o.activation } : {}),
    });
    return { deviceId: r.device_id, accessToken: r.access_token, expiresIn: r.expires_in, scope: r.scope, name: r.name };
  }

  /** An access token for an enrolled device or a registered service. */
  async token(keys: PrivateKeys, o: { subject: string; resource: string; scope?: string }): Promise<AccessToken> {
    const r = await this.form<{ access_token: string; expires_in: number; scope: string; name: string }>('/oauth/token', { grant_type: GRANT_ASSERTION, assertion: this.assertion(keys, o) });
    return { accessToken: r.access_token, expiresIn: r.expires_in, scope: r.scope, name: r.name };
  }
}
