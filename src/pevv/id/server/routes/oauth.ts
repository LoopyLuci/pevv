/**
 * Machines and other software: device enrolment, assertion and authorization-code grants, refresh rotation, introspection,
 * revocation and the OpenID Connect endpoints.
 */
import { unb64url } from '../../../bytes';
import {
  ACCESS_TTL, ASSERTION_TAG, ASSERTION_TTL, ENROL_TAG, GRANT_ASSERTION, GRANT_DEVICE_CODE, SKEW, type AccessClaims, type AssertionClaims, type EnrolClaims,
} from '../../shared/protocol';
import { fingerprint, parseSigned, SignedError, verifyParsed, type Parsed, type PublicKeys } from '../../shared/signed';
import { trustedKeys } from '../../shared/keyset';
import { verifyAccessToken } from '../../shared/token';
import { publicAccount } from '../accounts';
import type { Account, App } from '../app';
import { ApiError, bad, forbidden, notFound } from '../errors';
import { Out, str, type Ctx, type Route } from '../http';
import { USER_CODE } from '../limits';
import { equalText, newId, nodeSuite, random, secret, sha256b64url, sha256hex } from '../suite';
import { accessToken, jwk, orgClaims, signJwt } from '../tokens';

const DEVICE_REQUEST_TTL = 600;
const DEVICE_TTL = 365 * 86_400;
const DEVICE_IDLE = 90 * 86_400;
const CODE_TTL = 60;
const REFRESH_TTL = 30 * 86_400;
const REFRESH_GRACE = 10;
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

const oerr = (error: string, message: string, status = 400) => new ApiError(status, error, message);
const scopesOf = (s: string): string[] => [...new Set(s.split(' ').filter(Boolean))];
const within = (asked: string[], allowed: string[]) => asked.every((s) => allowed.includes(s));

interface Audience { id: string; scopes: string; groups_claim: number; secret_hash: string }
const audienceOf = (app: App, id: string) => app.db.get<Audience>('SELECT * FROM audiences WHERE id = ?', id);

interface Device { id: string; account_id: string; name: string; ed: string; ml: string; audience: string; scopes: string; last_used: number; expires: number }
interface Service { id: string; name: string; ed: string; ml: string; grants: string; disabled: number }
interface DeviceRequest {
  id: string; code_hash: string; user_code: string; name: string; ed: string; ml: string; fingerprint: string; audience: string; scopes: string;
  port: number; activation_hash: string; ip: string; created: number; expires: number; status: string; account_id: string; last_poll: number;
}
export interface Client { id: string; name: string; redirect_uris: string; audiences: string; scopes: string; secret_hash: string; alg: 'RS256' | 'ES256' | 'ML-DSA-65'; trusted: number }
interface Grant {
  id: string; client_id: string; account_id: string; scopes: string; resource: string; nonce: string; auth_time: number; amr: string; revoked: number;
  code_hash: string; code_expires: number; code_used: number; redirect_uri: string; challenge: string;
}

const keysOf = (r: { ed: string; ml: string }): PublicKeys => ({ ed: unb64url(r.ed), ml: unb64url(r.ml) });

/** Use a `jti` once. */
function spend(app: App, jti: unknown, until: number): void {
  if (typeof jti !== 'string' || jti.length < 16 || jti.length > 100) throw oerr('invalid_grant', 'the assertion has no usable id');
  if (app.db.run('INSERT OR IGNORE INTO used_jti(jti, expires) VALUES(?,?)', sha256hex(jti), until) !== 1) throw oerr('invalid_grant', 'that assertion was used already');
}

function parseAssertion(token: string): Parsed<AssertionClaims> {
  try {
    return parseSigned<AssertionClaims>(token, ASSERTION_TAG, 'assertion');
  } catch {
    throw oerr('invalid_grant', 'not a valid assertion');
  }
}

/** Signature, audience, age and single use. Returns the claims. */
function checkAssertion(app: App, p: Parsed<AssertionClaims>, keys: PublicKeys, subject: string): AssertionClaims {
  let a: AssertionClaims;
  try { a = verifyParsed(nodeSuite, keys, p); } catch { throw oerr('invalid_grant', 'the assertion signature does not verify'); }
  const now = app.now();
  if (a.iss !== subject || a.sub !== subject) throw oerr('invalid_grant', 'the assertion names another subject');
  if (a.aud !== `${app.config.issuer}/oauth/token`) throw oerr('invalid_grant', 'the assertion is for another server');
  if (!Number.isInteger(a.iat) || !Number.isInteger(a.exp) || a.exp - a.iat > ASSERTION_TTL || a.iat > now + SKEW || a.exp < now - SKEW) throw oerr('invalid_grant', 'the assertion is out of its time window; check the clock');
  spend(app, a.jti, a.exp + SKEW + 1);
  return a;
}

function deviceToken(app: App, d: Device, a: Account, wanted: string[]) {
  const aud = audienceOf(app, d.audience);
  if (!aud) throw oerr('invalid_grant', 'that audience is gone');
  // What the device was approved for, limited to what the audience still offers.
  const allowed = scopesOf(d.scopes).filter((s) => scopesOf(aud.scopes).includes(s));
  const scopes = wanted.length ? wanted : allowed;
  if (!scopes.length || !within(scopes, allowed)) throw oerr('invalid_scope', 'the device was not approved for that');
  app.db.run('UPDATE devices SET last_used = ? WHERE id = ?', app.now(), d.id);
  const token = accessToken(app, { sub: a.id, name: a.name, aud: d.audience, scope: scopes.join(' '), kind: 'user', device: d.id, ...(aud.groups_claim ? { orgs: orgClaims(app, a.id) } : {}) });
  return { access_token: token, token_type: 'Bearer', expires_in: ACCESS_TTL, scope: scopes.join(' '), name: a.name };
}

function assertionGrant(c: Ctx) {
  const p = parseAssertion(str(c, 'assertion', 16_384));
  const id = String(p.claims.sub ?? '');
  const d = c.app.db.get<Device>('SELECT * FROM devices WHERE id = ?', id);
  if (d) {
    const claims = checkAssertion(c.app, p, keysOf(d), d.id);
    const a = c.app.account(d.account_id);
    const now = c.app.now();
    if (!a || a.disabled || d.expires <= now || d.last_used <= now - DEVICE_IDLE) throw oerr('invalid_grant', 'this device is no longer enrolled');
    if (claims.resource !== d.audience) throw oerr('invalid_target', 'the device is enrolled for another audience');
    return deviceToken(c.app, d, a, scopesOf(String(claims.scope ?? '')));
  }
  const s = c.app.db.get<Service>('SELECT * FROM services WHERE id = ?', id);
  if (!s || s.disabled) throw oerr('invalid_grant', 'no such device or service');
  const claims = checkAssertion(c.app, p, keysOf(s), s.id);
  const grants = JSON.parse(s.grants) as Record<string, string[]>;
  const allowed = grants[claims.resource];
  const aud = audienceOf(c.app, claims.resource);
  if (!allowed || !aud) throw oerr('invalid_target', 'the service may not use that audience');
  const offered = allowed.filter((x) => scopesOf(aud.scopes).includes(x));
  const wanted = scopesOf(String(claims.scope ?? ''));
  const scopes = wanted.length ? wanted : offered;
  if (!scopes.length || !within(scopes, offered)) throw oerr('invalid_scope', 'the service may not have that');
  c.app.db.run('UPDATE services SET last_used = ? WHERE id = ?', c.app.now(), s.id);
  return { access_token: accessToken(c.app, { sub: s.id, name: s.name, aud: claims.resource, scope: scopes.join(' '), kind: 'service' }), token_type: 'Bearer', expires_in: ACCESS_TTL, scope: scopes.join(' '), name: s.name };
}

/** The waiting program collects an approved enrolment. */
function deviceCodeGrant(c: Ctx) {
  const app = c.app, now = app.now();
  const r = app.db.get<DeviceRequest>('SELECT * FROM device_requests WHERE code_hash = ?', sha256hex(str(c, 'device_code', 200)));
  if (!r || r.expires <= now) throw oerr('expired_token', 'the request has expired; start again');
  if (r.status === 'denied') throw oerr('access_denied', 'the request was refused');
  if (r.status === 'pending') {
    if (r.last_poll === now) throw oerr('slow_down', 'ask less often');
    app.db.run('UPDATE device_requests SET last_poll = ? WHERE id = ?', now, r.id);
    throw oerr('authorization_pending', 'waiting for approval');
  }
  // Proof that the caller holds the key the user approved.
  const p = parseAssertion(str(c, 'assertion', 16_384));
  const claims = checkAssertion(app, p, keysOf(r), r.fingerprint);
  if (r.port && !(r.activation_hash && equalText(sha256hex(str(c, 'activation', 200, false)), r.activation_hash))) {
    throw oerr('invalid_grant', 'the activation code from the browser is missing or wrong');
  }
  const a = app.account(r.account_id);
  if (!a || a.disabled) throw oerr('access_denied', 'the request was refused');
  const id = newId();
  app.db.tx(() => {
    if (app.db.run('DELETE FROM device_requests WHERE id = ?', r.id) !== 1) throw oerr('invalid_grant', 'collected already');
    app.db.run('INSERT INTO devices(id, account_id, name, ed, ml, fingerprint, audience, scopes, created, last_used, expires) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
      id, a.id, r.name, r.ed, r.ml, r.fingerprint, r.audience, r.scopes, now, now, now + DEVICE_TTL);
  });
  app.audit(a.id, 'device.enrolled', r.name, c.ip, { audience: r.audience, fingerprint: r.fingerprint });
  app.notify(a, `The device "${r.name}" was enrolled`);
  const d = app.db.get<Device>('SELECT * FROM devices WHERE id = ?', id)!;
  return { device_id: id, ...deviceToken(app, d, a, scopesOf(String(claims.scope ?? ''))) };
}

// ---- OpenID Connect ----

/** `client_secret_basic` or `client_secret_post`. */
function credentials(c: Ctx): { id: string; secret: string } {
  const basic = /^Basic ([A-Za-z0-9+/=]+)$/.exec(c.headers.authorization ?? '')?.[1];
  if (basic) {
    const text = Buffer.from(basic, 'base64').toString('utf8');
    const i = text.indexOf(':');
    try {
      return { id: decodeURIComponent(text.slice(0, i)), secret: decodeURIComponent(text.slice(i + 1)) };
    } catch {
      throw oerr('invalid_client', 'bad credentials', 401);
    }
  }
  return { id: str(c, 'client_id', 300, false), secret: str(c, 'client_secret', 200, false) };
}

function authClient(c: Ctx): Client {
  const { id, secret: s } = credentials(c);
  const client = c.app.db.get<Client>('SELECT * FROM clients WHERE id = ?', id);
  if (!client || (client.secret_hash && !(s && equalText(sha256hex(s), client.secret_hash)))) throw oerr('invalid_client', 'unknown client or wrong secret', 401);
  return client;
}

function userClaims(app: App, a: Account, scopes: string[]): Record<string, unknown> {
  return {
    ...(scopes.includes('profile') ? { preferred_username: a.name, name: a.display_name || a.name } : {}),
    ...(scopes.includes('email') && a.email ? { email: a.email, email_verified: !!a.email_verified } : {}),
    ...(scopes.includes('groups') ? { orgs: orgClaims(app, a.id) } : {}),
  };
}

function oidcTokens(app: App, client: Client, g: Grant, a: Account, scopes: string[], withRefresh: boolean) {
  const now = app.now();
  const aud = g.resource ? audienceOf(app, g.resource) : undefined;
  // A token for a resource server carries only that server's scopes.
  const tokenScopes = aud ? scopes.filter((s) => scopesOf(aud.scopes).includes(s)) : scopes;
  const out: Record<string, unknown> = {
    access_token: accessToken(app, { sub: a.id, name: a.name, aud: g.resource || app.config.issuer, scope: tokenScopes.join(' '), kind: 'user', gid: g.id, ...(aud?.groups_claim ? { orgs: orgClaims(app, a.id) } : {}) }),
    token_type: 'Bearer',
    expires_in: ACCESS_TTL,
    scope: scopes.join(' '),
  };
  if (scopes.includes('openid')) {
    out.id_token = signJwt(app.keys.jose(client.alg), {
      iss: app.config.issuer, sub: a.id, aud: client.id, iat: now, exp: now + ACCESS_TTL, auth_time: g.auth_time, amr: g.amr.split(' '),
      ...(g.nonce ? { nonce: g.nonce } : {}), ...userClaims(app, a, scopes),
    });
  }
  if (withRefresh) {
    const t = secret('pvr_');
    app.db.run('INSERT INTO refresh_tokens(hash, grant_id, created, expires) VALUES(?,?,?,?)', sha256hex(t), g.id, now, now + REFRESH_TTL);
    out.refresh_token = t;
  }
  return out;
}

function revokeGrant(app: App, id: string): void {
  app.db.run('UPDATE grants SET revoked = 1 WHERE id = ?', id);
  app.db.run('DELETE FROM refresh_tokens WHERE grant_id = ?', id);
}

function codeGrant(c: Ctx) {
  const app = c.app, now = app.now();
  const client = authClient(c);
  const g = app.db.get<Grant>('SELECT * FROM grants WHERE code_hash = ?', sha256hex(str(c, 'code', 200)));
  if (!g || g.client_id !== client.id) throw oerr('invalid_grant', 'the code is not valid');
  if (g.code_used) {
    // A second use means the code leaked: take back what the first one gave.
    revokeGrant(app, g.id);
    app.audit(g.account_id, 'oauth.code-reused', client.name, c.ip);
    throw oerr('invalid_grant', 'the code was used already');
  }
  app.db.run('UPDATE grants SET code_used = 1 WHERE id = ?', g.id);
  if (g.revoked || g.code_expires <= now || str(c, 'redirect_uri', 2000) !== g.redirect_uri) throw oerr('invalid_grant', 'the code is not valid');
  // RFC 7636 section 4.1: 43 to 128 characters of the unreserved set. A short verifier is no proof of anything.
  const verifier = str(c, 'code_verifier', 128);
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !equalText(sha256b64url(verifier), g.challenge)) throw oerr('invalid_grant', 'the code verifier does not match');
  const a = app.account(g.account_id);
  if (!a || a.disabled) throw oerr('invalid_grant', 'the account cannot sign in');
  const scopes = scopesOf(g.scopes);
  return oidcTokens(app, client, g, a, scopes, scopes.includes('offline_access'));
}

function refreshGrant(c: Ctx) {
  const app = c.app, now = app.now();
  const client = authClient(c);
  const hash = sha256hex(str(c, 'refresh_token', 200));
  const r = app.db.get<{ grant_id: string; expires: number; rotated_at: number }>('SELECT grant_id, expires, rotated_at FROM refresh_tokens WHERE hash = ?', hash);
  const g = r && app.db.get<Grant>('SELECT * FROM grants WHERE id = ?', r.grant_id);
  if (!r || !g || g.client_id !== client.id || g.revoked || r.expires <= now) throw oerr('invalid_grant', 'the refresh token is not valid');
  if (r.rotated_at) {
    // Two holders of one token. Right after rotation it is more likely two requests of the same client.
    if (now - r.rotated_at > REFRESH_GRACE) {
      revokeGrant(app, g.id);
      app.audit(g.account_id, 'oauth.refresh-reused', client.name, c.ip);
    }
    throw oerr('invalid_grant', 'the refresh token was used already');
  }
  const a = app.account(g.account_id);
  if (!a || a.disabled) throw oerr('invalid_grant', 'the account cannot sign in');
  const asked = scopesOf(str(c, 'scope', 1000, false));
  const granted = scopesOf(g.scopes);
  if (asked.length && !within(asked, granted)) throw oerr('invalid_scope', 'more than was granted');
  app.db.run('UPDATE refresh_tokens SET rotated_at = ? WHERE hash = ?', now, hash);
  return oidcTokens(app, client, g, a, asked.length ? asked : granted, true);
}

/** Verify one of our own access tokens: signature, times and whether what it came from still stands. */
function liveAccessToken(app: App, token: string, audience: string): AccessClaims | null {
  const keys = trustedKeys(nodeSuite, app.keys.keySet(app.config.issuer), app.config.issuer, [app.keys.pin]);
  let c: AccessClaims;
  try {
    c = verifyAccessToken(nodeSuite, keys, token, { issuer: app.config.issuer, audience, now: app.now() });
  } catch (e) {
    if (e instanceof SignedError) return null;
    throw e;
  }
  if (c.exp <= app.now()) return null;
  if (c.kind === 'service') return app.db.get('SELECT 1 FROM services WHERE id = ? AND disabled = 0', c.sub) ? c : null;
  const a = app.account(c.sub);
  if (!a || a.disabled) return null;
  if (c.device && !app.db.get('SELECT 1 FROM devices WHERE id = ?', c.device)) return null;
  if (c.gid && !app.db.get('SELECT 1 FROM grants WHERE id = ? AND revoked = 0', c.gid)) return null;
  return c;
}

function introspect(c: Ctx) {
  const app = c.app;
  const { id, secret: s } = credentials(c);
  const token = str(c, 'token', 16_384);
  const aud = audienceOf(app, id);
  if (!aud || !s || !equalText(sha256hex(s), aud.secret_hash)) throw oerr('invalid_client', 'unknown resource server or wrong secret', 401);
  if (token.startsWith('pvt_')) {
    const t = app.db.get<{ id: string; account_id: string; audience: string; scopes: string; created: number; expires: number }>('SELECT * FROM api_tokens WHERE hash = ?', sha256hex(token));
    const a = t && app.account(t.account_id);
    if (!t || !a || a.disabled || t.expires <= app.now() || t.audience !== aud.id) return { active: false };
    app.db.run('UPDATE api_tokens SET last_used = ? WHERE id = ?', app.now(), t.id);
    return { active: true, iss: app.config.issuer, sub: a.id, username: a.name, aud: t.audience, scope: t.scopes, iat: t.created, exp: t.expires, kind: 'user', token_type: 'api_token', ...(aud.groups_claim ? { orgs: orgClaims(app, a.id) } : {}) };
  }
  // A resource server learns only about tokens made for it.
  const claims = liveAccessToken(app, token, aud.id);
  return claims ? { active: true, ...claims, username: claims.name, token_type: 'Bearer' } : { active: false };
}

// ---- authorization endpoint (driven by the UI page at /oauth/authorize) ----

interface AuthzParams { client: Client; redirectUri: string; scopes: string[]; state: string; nonce: string; challenge: string; resource: string; error?: string }

function authorizeParams(c: Ctx): AuthzParams {
  // Until the client and the redirect URI are certain, nothing is sent anywhere.
  const client = c.app.db.get<Client>('SELECT * FROM clients WHERE id = ?', str(c, 'client_id', 100));
  if (!client) throw bad('unknown application');
  const redirectUri = str(c, 'redirect_uri', 2000);
  if (!(JSON.parse(client.redirect_uris) as string[]).includes(redirectUri)) throw bad('that redirect address is not registered for this application');
  const state = str(c, 'state', 1000, false);
  const nonce = str(c, 'nonce', 200, false);
  const resource = str(c, 'resource', 300, false);
  const challenge = str(c, 'code_challenge', 128, false);
  const scopes = scopesOf(str(c, 'scope', 1000, false));
  let error = '';
  if (str(c, 'response_type', 40, false) !== 'code') error = 'unsupported_response_type';
  else if (str(c, 'code_challenge_method', 10, false) !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) error = 'invalid_request';
  else if (resource && !(JSON.parse(client.audiences) as string[]).includes(resource)) error = 'invalid_target';
  else if (!scopes.length || !within(scopes, scopesOf(client.scopes))) error = 'invalid_scope';
  return { client, redirectUri, scopes: error ? [] : scopes, state, nonce, challenge, resource, ...(error ? { error } : {}) };
}

function redirectWith(uri: string, params: Record<string, string>): string {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v) u.searchParams.set(k, v);
  return u.href;
}

function consented(c: Ctx, p: AuthzParams): boolean {
  if (p.client.trusted) return true;
  const have = c.app.db.get<{ scopes: string }>('SELECT scopes FROM consents WHERE account_id = ? AND client_id = ?', c.account.id, p.client.id);
  return !!have && within(p.scopes, scopesOf(have.scopes));
}

// ---- device approval ----

function pendingRequest(c: Ctx, id: string, userCode: string): DeviceRequest {
  let r: DeviceRequest | undefined;
  if (id) r = c.app.db.get<DeviceRequest>("SELECT * FROM device_requests WHERE id = ? AND port > 0 AND status = 'pending' AND expires > ?", id, c.app.now());
  else {
    const key = `uc:${c.account.id}`;
    c.app.limits.check(key, c.app.now());
    r = c.app.db.get<DeviceRequest>("SELECT * FROM device_requests WHERE user_code = ? AND port = 0 AND status = 'pending' AND expires > ?", userCode.toUpperCase().replace(/[^A-Z]/g, ''), c.app.now());
    if (!r) c.app.limits.hit(key, USER_CODE, c.app.now());
  }
  if (!r) throw notFound('waiting request (it may have expired)');
  return r;
}

export const oauthRoutes: Route[] = [
  {
    method: 'GET', path: '/.well-known/openid-configuration', auth: 'public', oauth: true,
    handler: (c) => {
      const i = c.app.config.issuer;
      return {
        issuer: i,
        authorization_endpoint: `${i}/oauth/authorize`,
        token_endpoint: `${i}/oauth/token`,
        userinfo_endpoint: `${i}/oauth/userinfo`,
        jwks_uri: `${i}/oauth/jwks`,
        introspection_endpoint: `${i}/oauth/introspect`,
        revocation_endpoint: `${i}/oauth/revoke`,
        device_authorization_endpoint: `${i}/oauth/device_authorization`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token', GRANT_DEVICE_CODE, GRANT_ASSERTION],
        code_challenge_methods_supported: ['S256'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256', 'ES256', 'ML-DSA-65'],
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
        scopes_supported: ['openid', 'profile', 'email', 'groups', 'offline_access'],
        authorization_response_iss_parameter_supported: true,
      };
    },
  },
  { method: 'GET', path: '/oauth/jwks', auth: 'public', oauth: true, handler: (c) => ({ keys: c.app.keys.file.jose.map(jwk) }) },

  {
    method: 'POST', path: '/oauth/device_authorization', auth: 'public', oauth: true, authRoute: true,
    handler: (c) => {
      const app = c.app, now = app.now();
      let e: EnrolClaims;
      try {
        const p = parseSigned<EnrolClaims>(str(c, 'request', 16_384), ENROL_TAG, 'enrol');
        // Signed with the key it asks to enrol: the sender holds that key, and every parameter is under the signature.
        e = verifyParsed(nodeSuite, keysOf({ ed: String(p.claims.ed25519), ml: String(p.claims.mldsa65) }), p);
      } catch {
        throw oerr('invalid_request', 'not a valid enrolment request');
      }
      if (e.issuer !== app.config.issuer) throw oerr('invalid_request', 'the request is for another server');
      if (!Number.isInteger(e.iat) || Math.abs(now - e.iat) > SKEW) throw oerr('invalid_request', 'the request is out of its time window; check the clock');
      spend(app, e.nonce, now + 2 * SKEW + 1);
      const name = String(e.name ?? '').trim();
      if (!name || name.length > 64 || !/^[\p{L}\p{N} ._@()'-]+$/u.test(name)) throw oerr('invalid_request', 'give the device a short plain name');
      const aud = audienceOf(app, String(e.audience));
      if (!aud) throw oerr('invalid_target', 'no such audience');
      const scopes = scopesOf(String(e.scope ?? ''));
      if (!scopes.length || !within(scopes, scopesOf(aud.scopes))) throw oerr('invalid_scope', `choose scopes from: ${aud.scopes}`);
      const port = e.port === undefined ? 0 : Number(e.port);
      if (e.port !== undefined && !(Number.isInteger(port) && port >= 1024 && port <= 65535)) throw oerr('invalid_request', 'bad loopback port');
      if (!port && !app.config.deviceCodeFlow) throw oerr('access_denied', 'enrolment by typed code is turned off; enrol from a machine with a browser');
      const waiting = app.db.get<{ n: number; mine: number }>('SELECT COUNT(*) AS n, COUNT(CASE WHEN ip = ? THEN 1 END) AS mine FROM device_requests WHERE expires > ?', c.ip, now)!;
      if (waiting.n >= 200 || waiting.mine >= 5) throw oerr('slow_down', 'too many enrolments are waiting; try again later', 429);
      const id = newId();
      const code = secret();
      const userCode = port ? '' : Array.from(random(8), (b) => USER_CODE_ALPHABET[b % USER_CODE_ALPHABET.length]).join('');
      const fp = fingerprint(keysOf({ ed: e.ed25519, ml: e.mldsa65 }));
      app.db.run("INSERT INTO device_requests(id, code_hash, user_code, name, ed, ml, fingerprint, audience, scopes, port, ip, created, expires, status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'pending')",
        id, sha256hex(code), userCode, name, e.ed25519, e.mldsa65, fp, aud.id, scopes.join(' '), port, c.ip, now, now + DEVICE_REQUEST_TTL);
      return {
        device_code: code,
        expires_in: DEVICE_REQUEST_TTL,
        interval: 2,
        verification_uri: `${app.config.issuer}/device`,
        ...(port ? { approve_uri: `${app.config.issuer}/device?request=${id}` } : { user_code: `${userCode.slice(0, 4)}-${userCode.slice(4)}` }),
      };
    },
  },
  {
    method: 'POST', path: '/oauth/token', auth: 'public', oauth: true, authRoute: true,
    handler: (c) => {
      switch (str(c, 'grant_type', 100)) {
        case GRANT_ASSERTION: return assertionGrant(c);
        case GRANT_DEVICE_CODE: return deviceCodeGrant(c);
        case 'authorization_code': return codeGrant(c);
        case 'refresh_token': return refreshGrant(c);
        default: throw oerr('unsupported_grant_type', 'unsupported grant type');
      }
    },
  },
  {
    method: 'GET', path: '/oauth/userinfo', auth: 'public', oauth: true,
    handler: (c) => {
      const token = /^Bearer (\S+)$/.exec(c.headers.authorization ?? '')?.[1];
      const claims = token ? liveAccessToken(c.app, token, c.app.config.issuer) : null;
      const a = claims && claims.kind === 'user' ? c.app.account(claims.sub) : undefined;
      if (!claims || !a) return new Out({ error: 'invalid_token' }, 401, { 'www-authenticate': 'Bearer error="invalid_token"' });
      return { sub: a.id, ...userClaims(c.app, a, scopesOf(claims.scope)) };
    },
  },
  { method: 'POST', path: '/oauth/introspect', auth: 'public', oauth: true, handler: introspect },
  {
    method: 'POST', path: '/oauth/revoke', auth: 'public', oauth: true,
    handler: (c) => {
      const client = authClient(c);
      const r = c.app.db.get<{ grant_id: string }>('SELECT r.grant_id FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.hash = ? AND g.client_id = ?', sha256hex(str(c, 'token', 16_384)), client.id);
      if (r) revokeGrant(c.app, r.grant_id);
      return {};
    },
  },

  {
    method: 'POST', path: '/api/v1/authorize', auth: 'full',
    handler: (c) => {
      const p = authorizeParams(c);
      if (p.error) return { redirect: redirectWith(p.redirectUri, { error: p.error, state: p.state, iss: c.app.config.issuer }) };
      return { client: { id: p.client.id, name: p.client.name }, scopes: p.scopes, resource: p.resource, consentNeeded: !consented(c, p), account: publicAccount(c.account) };
    },
  },
  {
    method: 'POST', path: '/api/v1/authorize/decide', auth: 'full',
    handler: (c) => {
      const p = authorizeParams(c);
      const iss = c.app.config.issuer;
      if (p.error) return { redirect: redirectWith(p.redirectUri, { error: p.error, state: p.state, iss }) };
      if (c.body.allow !== true) return { redirect: redirectWith(p.redirectUri, { error: 'access_denied', state: p.state, iss }) };
      if (!p.client.trusted) {
        const have = c.app.db.get<{ scopes: string }>('SELECT scopes FROM consents WHERE account_id = ? AND client_id = ?', c.account.id, p.client.id);
        const all = [...new Set([...scopesOf(have?.scopes ?? ''), ...p.scopes])].join(' ');
        c.app.db.run('INSERT INTO consents(account_id, client_id, scopes) VALUES(?,?,?) ON CONFLICT(account_id, client_id) DO UPDATE SET scopes = excluded.scopes', c.account.id, p.client.id, all);
      }
      const code = secret();
      const now = c.app.now();
      c.app.db.run('INSERT INTO grants(id, client_id, account_id, scopes, resource, nonce, auth_time, amr, created, code_hash, code_expires, redirect_uri, challenge) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
        newId(), p.client.id, c.account.id, p.scopes.join(' '), p.resource, p.nonce, c.session.created, c.session.amr, now, sha256hex(code), now + CODE_TTL, p.redirectUri, p.challenge);
      c.app.audit(c.account.id, 'oauth.authorized', p.client.name, c.ip, { scopes: p.scopes });
      return { redirect: redirectWith(p.redirectUri, { code, state: p.state, iss }) };
    },
  },

  {
    method: 'POST', path: '/api/v1/devices/pending', auth: 'full',
    handler: (c) => {
      const r = pendingRequest(c, str(c, 'request', 64, false), str(c, 'userCode', 20, false));
      return { id: r.id, name: r.name, audience: r.audience, scopes: scopesOf(r.scopes), fingerprint: r.fingerprint, ip: r.ip, ageSeconds: c.app.now() - r.created, loopback: r.port > 0 };
    },
  },
  {
    method: 'POST', path: '/api/v1/devices/approve', auth: 'stepup',
    handler: (c) => {
      const r = pendingRequest(c, str(c, 'request', 64, false), str(c, 'userCode', 20, false));
      const approve = c.body.approve === true;
      const activation = approve && r.port ? secret() : '';
      if (c.app.db.run("UPDATE device_requests SET status = ?, account_id = ?, activation_hash = ? WHERE id = ? AND status = 'pending'",
        approve ? 'approved' : 'denied', c.account.id, activation ? sha256hex(activation) : '', r.id) !== 1) throw forbidden('that request was answered already');
      c.app.audit(c.account.id, approve ? 'device.approved' : 'device.denied', r.name, c.ip, { fingerprint: r.fingerprint, requester: r.ip });
      if (!r.port) return { ok: true };
      // The activation code goes to the approving browser's own machine: a request from elsewhere never receives it.
      const q = new URLSearchParams(approve ? { activation } : { error: 'access_denied' });
      return { redirect: `http://127.0.0.1:${r.port}/pevv-callback?${q.toString()}` };
    },
  },
  {
    method: 'GET', path: '/api/v1/devices', auth: 'full',
    handler: (c) => ({
      devices: c.app.db.all<{ id: string; name: string; fingerprint: string; audience: string; scopes: string; created: number; last_used: number; expires: number }>(
        'SELECT id, name, fingerprint, audience, scopes, created, last_used, expires FROM devices WHERE account_id = ? ORDER BY created DESC', c.account.id)
        .map((d) => ({ ...d, scopes: scopesOf(d.scopes) })),
    }),
  },
  {
    method: 'POST', path: '/api/v1/devices/revoke', auth: 'full',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM devices WHERE id = ? AND account_id = ?', str(c, 'id', 64), c.account.id) !== 1) throw notFound('device');
      c.app.audit(c.account.id, 'device.revoked', '', c.ip);
      return { ok: true };
    },
  },
];
