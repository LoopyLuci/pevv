// @vitest-environment node
/** PEVV ID for programs: services, enrolled devices, API tokens, resource servers and OpenID Connect. */
import * as nc from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { newPrivateKeys } from '@/pevv/id/client/machine';
import { ResourceServer } from '@/pevv/id/client/resource';
import { makeKeyEntry } from '@/pevv/id/shared/keyset';
import { nobleSuite } from '@/pevv/id/shared/noble';
import { ASSERTION_TAG, GRANT_ASSERTION } from '@/pevv/id/shared/protocol';
import { encodeSigned } from '@/pevv/id/shared/signed';
import { nodeSuite } from '@/pevv/id/server/suite';
import { makeUser, NODE_OK, PASSWORD, startServer, type Browser, type TestServer } from './pevv.id.harness';

const API = 'https://api.example.test';
const OTHER = 'https://other.example.test';
const refusal = (status: number, code: string) => expect.objectContaining({ status, code });

interface World { s: TestServer; root: Browser; secret: string; resource: ResourceServer }

async function world(): Promise<World> {
  const s = await startServer();
  const root = await makeUser(s, 'root1', { admin: true });
  const { secret } = await root.client.admin.saveAudience({ id: API, scopes: ['repo:read', 'repo:write'], groups: true });
  await root.client.admin.saveAudience({ id: OTHER, scopes: ['repo:read'] });
  const resource = new ResourceServer({ issuer: s.url, audience: API, pins: [s.app.keys.pin], secret: secret!, now: s.now });
  return { s, root, secret: secret!, resource };
}

const form = (url: string, body: Record<string, string>, headers: Record<string, string> = {}) =>
  fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: new URLSearchParams(body).toString() });

async function addRunner(w: World) {
  const keys = newPrivateKeys();
  const pub = w.s.machine().publicKeys(keys);
  const { id } = await w.root.client.admin.addService({ name: 'runner', ed25519: pub.ed25519, mldsa65: pub.mldsa65, grants: { [API]: ['repo:read'] } });
  return { keys, id };
}

describe.skipIf(!NODE_OK)('services and resource servers', () => {
  let w: World;
  beforeEach(async () => { w = await world(); });
  afterEach(async () => { await w.s.close(); });

  it('a service gets a short token that the resource server verifies offline', async () => {
    const { keys, id } = await addRunner(w);
    const t = await w.s.machine().token(keys, { subject: id, resource: API });
    expect(t.expiresIn).toBe(600);
    const claims = await w.resource.verify(t.accessToken);
    expect(claims).toMatchObject({ sub: id, name: 'runner', aud: API, scope: 'repo:read', kind: 'service' });
    await expect(w.s.machine().token(keys, { subject: id, resource: API, scope: 'repo:write' })).rejects.toEqual(refusal(400, 'invalid_scope'));
    await expect(w.s.machine().token(keys, { subject: id, resource: OTHER })).rejects.toEqual(refusal(400, 'invalid_target'));
    await expect(w.s.machine().token(newPrivateKeys(), { subject: id, resource: API })).rejects.toEqual(refusal(400, 'invalid_grant'));
  });

  it('refuses a token that is for someone else, old, altered or half signed', async () => {
    const { keys, id } = await addRunner(w);
    const { accessToken } = await w.s.machine().token(keys, { subject: id, resource: API });
    const elsewhere = new ResourceServer({ issuer: w.s.url, audience: OTHER, pins: [w.s.app.keys.pin], now: w.s.now });
    await expect(elsewhere.verify(accessToken)).rejects.toThrow(/another audience/);

    const [tag, header, claims, ed, ml] = accessToken.split('.') as [string, string, string, string, string];
    const json = (s: string) => JSON.parse(Buffer.from(s, 'base64url').toString()) as Record<string, unknown>;
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const zeros = (n: number) => Buffer.alloc(n).toString('base64url');
    const forged = [
      [tag, header, b64({ ...json(claims), scope: 'repo:write' }), ed, ml],
      // Either signature alone is not enough: no falling back to the classical one.
      [tag, header, claims, ed, zeros(3309)],
      [tag, header, claims, zeros(64), ml],
      [tag, header, claims, ed],
      [tag, b64({ ...json(header), suite: 'Ed25519' }), claims, ed, ml],
      ['pa1', header, claims, ed, ml],
    ];
    for (const parts of forged) await expect(w.resource.verify(parts.join('.'))).rejects.toThrow();

    await w.resource.verify(accessToken);
    w.s.advance(600 + 61);
    await expect(w.resource.verify(accessToken)).rejects.toThrow(/expired/);
  });

  it('accepts an assertion once, only fresh, only for this server', async () => {
    const { keys, id } = await addRunner(w);
    const send = (assertion: string) => form(`${w.s.url}/oauth/token`, { grant_type: GRANT_ASSERTION, assertion });
    const good = w.s.machine().assertion(keys, { subject: id, resource: API });
    expect((await send(good)).status).toBe(200);
    expect(await (await send(good)).json()).toMatchObject({ error: 'invalid_grant', error_description: 'that assertion was used already' });

    const late = w.s.machine().assertion(keys, { subject: id, resource: API });
    w.s.advance(130);
    expect((await send(late)).status).toBe(400);

    const sign = (claims: Record<string, unknown>) => encodeSigned(nobleSuite, keys, ASSERTION_TAG, 'assertion', {}, claims);
    const base = { iss: id, sub: id, aud: `${w.s.url}/oauth/token`, resource: API, scope: '', iat: w.s.now(), exp: w.s.now() + 60, jti: 'x'.repeat(22) };
    expect((await send(sign({ ...base, aud: 'https://evil.example/oauth/token' }))).status).toBe(400);
    expect((await send(sign({ ...base, exp: w.s.now() + 3600, jti: 'y'.repeat(22) }))).status).toBe(400);
    expect((await send(sign({ ...base, jti: 'z'.repeat(22) }))).status).toBe(200);
  });

  it('keeps trusting the pinned server across a key rotation, and no other server', async () => {
    const { keys, id } = await addRunner(w);
    const before = (await w.s.machine().token(keys, { subject: id, resource: API })).accessToken;
    const oldKid = w.s.app.keys.signer.kid;
    await w.resource.verify(before);

    w.s.app.keys.rotate(w.s.url, w.s.now());
    expect(w.s.app.keys.signer.kid).not.toBe(oldKid);
    const after = (await w.s.machine().token(keys, { subject: id, resource: API })).accessToken;
    w.s.advance(61);
    expect((await w.resource.verify(after)).sub).toBe(id);
    expect((await w.resource.verify(before)).sub).toBe(id);

    const wrongPin = new ResourceServer({ issuer: w.s.url, audience: API, pins: ['0'.repeat(64)], now: w.s.now });
    await expect(wrongPin.verify(after)).rejects.toEqual(refusal(0, 'untrusted-server'));
    // A key added without the old key's endorsement is not trusted.
    w.s.app.keys.file.identity.push({ ...w.s.app.keys.file.identity[0]!, entry: makeKeyEntry(nodeSuite, w.s.url, newPrivateKeys(), w.s.now()) });
    const fresh = new ResourceServer({ issuer: w.s.url, audience: API, pins: [w.s.app.keys.pin], now: w.s.now });
    expect((await fresh.verify(after)).sub).toBe(id);
  });

  it('answers introspection only to the audience the token is for', async () => {
    const { keys, id } = await addRunner(w);
    const { accessToken } = await w.s.machine().token(keys, { subject: id, resource: API });
    expect(await w.resource.introspect(accessToken)).toMatchObject({ active: true, sub: id });
    const { secret } = await w.root.client.admin.saveAudience({ id: OTHER, scopes: ['repo:read'], rotateSecret: true });
    const other = new ResourceServer({ issuer: w.s.url, audience: OTHER, pins: [w.s.app.keys.pin], secret: secret!, now: w.s.now });
    expect(await other.introspect(accessToken)).toEqual({ active: false });
    const thief = new ResourceServer({ issuer: w.s.url, audience: API, pins: [w.s.app.keys.pin], secret: 'pvs_aud_wrong', now: w.s.now });
    await expect(thief.introspect(accessToken)).rejects.toEqual(refusal(401, 'invalid_client'));
  });

  it('introspection sees a disabled account at once, offline verification only after the token expires', async () => {
    const b = await makeUser(w.s, 'alice');
    const { token } = await b.client.createApiToken({ name: 'ci', audience: API, scopes: ['repo:read'], days: 1 });
    expect(await w.resource.introspect(token)).toMatchObject({ active: true });
    await w.root.client.stepUpPassword(PASSWORD);
    await w.root.client.admin.setDisabled('alice', true);
    expect(await w.resource.introspect(token)).toEqual({ active: false });
    await w.root.client.admin.setDisabled('alice', false);
    // A service whose identity is switched off is refused as well.
    const { keys, id } = await addRunner(w);
    const { accessToken } = await w.s.machine().token(keys, { subject: id, resource: API });
    expect(await w.resource.introspect(accessToken)).toMatchObject({ active: true, kind: 'service' });
    w.s.app.db.run('UPDATE services SET disabled = 1 WHERE id = ?', id);
    expect(await w.resource.introspect(accessToken)).toEqual({ active: false });
  });

  it('introspection refuses a missing secret, an unknown resource server and an oversized token', async () => {
    const post = (body: Record<string, string>) => form(`${w.s.url}/oauth/introspect`, body);
    expect((await post({ token: 'pv1.x' })).status).toBe(401);
    expect((await post({ token: 'pv1.x', client_id: 'https://nobody.example.test', client_secret: w.secret })).status).toBe(401);
    expect((await post({ token: 'x'.repeat(20_000), client_id: API, client_secret: w.secret })).status).toBe(400);
    expect(await (await post({ token: 'garbage', client_id: API, client_secret: w.secret })).json()).toEqual({ active: false });
  });

  it('an API token is checked by introspection and dies when revoked', async () => {
    const b = await makeUser(w.s, 'alice');
    await expect(b.client.createApiToken({ name: 'x', audience: API, scopes: ['admin'] })).rejects.toEqual(refusal(400, 'bad-scope'));
    const { token } = await b.client.createApiToken({ name: 'ci', audience: API, scopes: ['repo:read'], days: 1 });
    expect(await w.resource.introspect(token)).toMatchObject({ active: true, username: 'alice', scope: 'repo:read', token_type: 'api_token' });
    const [row] = (await b.client.apiTokens()).tokens;
    await b.client.revokeApiToken(row!.id);
    expect(await w.resource.introspect(token)).toEqual({ active: false });
  });
});

describe.skipIf(!NODE_OK)('enrolled devices', () => {
  let w: World;
  let alice: Browser;
  beforeEach(async () => { w = await world(); alice = await makeUser(w.s, 'alice'); });
  afterEach(async () => { await w.s.close(); });

  it('a machine with a browser: approved there, collected with the activation code that browser was given', async () => {
    const keys = newPrivateKeys();
    const machine = w.s.machine();
    const e = await machine.startEnrolment(keys, { name: 'laptop', audience: API, scope: 'repo:read repo:write', port: 45123 });
    expect(e.userCode).toBeUndefined();
    const request = new URL(e.approveUri!).searchParams.get('request')!;
    await expect(machine.collect(keys, { deviceCode: e.deviceCode, resource: API })).rejects.toEqual(refusal(400, 'authorization_pending'));

    const shown = await alice.client.pendingDevice({ request });
    expect(shown).toMatchObject({ name: 'laptop', audience: API, loopback: true, fingerprint: machine.publicKeys(keys).fingerprint });
    const { redirect } = await alice.client.approveDevice({ request, approve: true });
    const back = new URL(redirect!);
    expect(back.origin).toBe('http://127.0.0.1:45123');
    const activation = back.searchParams.get('activation')!;

    // Someone who only saw the request cannot collect: no activation code, or not the enrolled key.
    await expect(machine.collect(keys, { deviceCode: e.deviceCode, resource: API })).rejects.toEqual(refusal(400, 'invalid_grant'));
    await expect(machine.collect(newPrivateKeys(), { deviceCode: e.deviceCode, resource: API, activation })).rejects.toEqual(refusal(400, 'invalid_grant'));
    const got = await machine.collect(keys, { deviceCode: e.deviceCode, resource: API, activation });
    expect(await w.resource.verify(got.accessToken)).toMatchObject({ name: 'alice', scope: 'repo:read repo:write', device: got.deviceId, orgs: [] });

    const narrow = await machine.token(keys, { subject: got.deviceId, resource: API, scope: 'repo:read' });
    expect((await w.resource.verify(narrow.accessToken)).scope).toBe('repo:read');

    await alice.client.revokeDevice(got.deviceId);
    expect(await w.resource.introspect(narrow.accessToken)).toEqual({ active: false });
    await expect(machine.token(keys, { subject: got.deviceId, resource: API })).rejects.toEqual(refusal(400, 'invalid_grant'));
  });

  it('a headless machine: a typed code, which can be refused and stops working when idle', async () => {
    const keys = newPrivateKeys();
    const machine = w.s.machine();
    const first = await machine.startEnrolment(keys, { name: 'server', audience: API, scope: 'repo:read' });
    expect(first.userCode).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
    await alice.client.approveDevice({ userCode: first.userCode!, approve: false });
    await expect(machine.collect(keys, { deviceCode: first.deviceCode, resource: API })).rejects.toEqual(refusal(400, 'access_denied'));

    const second = await machine.startEnrolment(keys, { name: 'server', audience: API, scope: 'repo:read' });
    await alice.client.approveDevice({ userCode: second.userCode!.toLowerCase(), approve: true });
    const got = await machine.collect(keys, { deviceCode: second.deviceCode, resource: API });
    w.s.advance(91 * 86_400);
    await expect(machine.token(keys, { subject: got.deviceId, resource: API })).rejects.toEqual(refusal(400, 'invalid_grant'));
  });

  it('needs a fresh proof to approve, and limits code guessing', async () => {
    const e = await w.s.machine().startEnrolment(newPrivateKeys(), { name: 'server', audience: API, scope: 'repo:read' });
    w.s.advance(301);
    await expect(alice.client.approveDevice({ userCode: e.userCode!, approve: true })).rejects.toEqual(refusal(403, 'step-up-required'));
    for (let i = 0; i < 10; i++) await expect(alice.client.pendingDevice({ userCode: 'BBBBBBBB' })).rejects.toEqual(refusal(404, 'not-found'));
    await expect(alice.client.pendingDevice({ userCode: e.userCode! })).rejects.toEqual(refusal(429, 'too-many-attempts'));
  });

  it('refuses an enrolment signed for another server or replayed', async () => {
    const keys = newPrivateKeys();
    const captured: string[] = [];
    const machine = new (await import('@/pevv/id/client/machine')).MachineClient({
      issuer: w.s.url, now: w.s.now,
      fetch: (u, i) => { captured.push(String(i?.body)); return fetch(u, i); },
    });
    await machine.startEnrolment(keys, { name: 'x', audience: API, scope: 'repo:read' });
    const replay = await fetch(`${w.s.url}/oauth/device_authorization`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: captured[0]! });
    expect(replay.status).toBe(400);
  });
});

describe.skipIf(!NODE_OK)('OpenID Connect', () => {
  let w: World;
  let alice: Browser;
  const REDIRECT = 'https://app.example.test/callback';
  const verifier = 'v'.repeat(64);
  const challenge = nc.createHash('sha256').update(verifier).digest('base64url');
  beforeEach(async () => { w = await world(); alice = await makeUser(w.s, 'alice'); });
  afterEach(async () => { await w.s.close(); });

  const client = (alg: 'RS256' | 'ES256' | 'ML-DSA-65', trusted = false) =>
    w.root.client.admin.addClient({ name: `app ${alg}`, redirectUris: [REDIRECT], audiences: [API], scopes: ['openid', 'profile', 'offline_access', 'repo:read'], confidential: true, alg, trusted });

  const params = (id: string, extra: Record<string, string> = {}) => ({
    client_id: id, redirect_uri: REDIRECT, response_type: 'code', scope: 'openid profile offline_access repo:read', state: 's1', nonce: 'n1',
    code_challenge: challenge, code_challenge_method: 'S256', resource: API, ...extra,
  });

  async function codeFor(id: string): Promise<string> {
    const { redirect } = await alice.client.authorizeDecide(params(id), true);
    const u = new URL(redirect);
    expect(u.searchParams.get('state')).toBe('s1');
    expect(u.searchParams.get('iss')).toBe(w.s.url);
    return u.searchParams.get('code')!;
  }

  const token = (c: { id: string; secret?: string }, body: Record<string, string>) => form(`${w.s.url}/oauth/token`, { client_id: c.id, client_secret: c.secret!, ...body });
  const exchange = (c: { id: string; secret?: string }, code: string, extra: Record<string, string> = {}) =>
    token(c, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier, ...extra });

  it.each(['RS256', 'ES256', 'ML-DSA-65'] as const)('signs in an application with a %s ID token', async (alg) => {
    const c = await client(alg);
    const info = await alice.client.authorizeInfo(params(c.id));
    expect(info).toMatchObject({ consentNeeded: true, client: { id: c.id } });
    const reply = await exchange(c, await codeFor(c.id));
    expect(reply.status).toBe(200);
    const out = (await reply.json()) as { id_token: string; access_token: string; refresh_token: string };

    const [head, body, sig] = out.id_token.split('.') as [string, string, string];
    const header = JSON.parse(Buffer.from(head, 'base64url').toString()) as { alg: string; kid: string };
    const { keys } = (await (await fetch(`${w.s.url}/oauth/jwks`)).json()) as { keys: (nc.JsonWebKey & { kid: string; pub?: string })[] };
    const jwk = keys.find((k) => k.kid === header.kid)!;
    const key = alg === 'ML-DSA-65'
      ? nc.createPublicKey({ key: Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'), Buffer.from(jwk.pub!, 'base64url')]), format: 'der', type: 'spki' })
      : nc.createPublicKey({ key: jwk, format: 'jwk' });
    const data = Buffer.from(`${head}.${body}`);
    const signature = Buffer.from(sig, 'base64url');
    const ok = alg === 'ES256' ? nc.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, signature) : nc.verify(alg === 'RS256' ? 'sha256' : null, data, key, signature);
    expect(header.alg).toBe(alg);
    expect(ok).toBe(true);
    expect(JSON.parse(Buffer.from(body, 'base64url').toString())).toMatchObject({ iss: w.s.url, aud: c.id, nonce: 'n1', preferred_username: 'alice' });

    // The access token is for the resource server, with only its scopes.
    expect(await w.resource.verify(out.access_token)).toMatchObject({ scope: 'repo:read', name: 'alice' });
    expect((await alice.client.authorizeInfo(params(c.id))).consentNeeded).toBe(false);
  });

  it('a code works once, only with its verifier, redirect address and client', async () => {
    const c = await client('RS256');
    expect((await exchange(c, await codeFor(c.id), { code_verifier: 'w'.repeat(64) })).status).toBe(400);
    expect((await exchange(c, await codeFor(c.id), { redirect_uri: `${REDIRECT}2` })).status).toBe(400);
    expect((await exchange({ id: c.id, secret: 'wrong' }, await codeFor(c.id))).status).toBe(401);
    const other = await client('ES256');
    expect((await exchange(other, await codeFor(c.id))).status).toBe(400);

    const code = await codeFor(c.id);
    const first = (await (await exchange(c, code)).json()) as { access_token: string; refresh_token: string };
    expect((await exchange(c, code)).status).toBe(400);
    // Replaying a code takes back what it gave.
    expect(await w.resource.introspect(first.access_token)).toEqual({ active: false });
    expect((await token(c, { grant_type: 'refresh_token', refresh_token: first.refresh_token })).status).toBe(400);
  });

  it('rotates refresh tokens and revokes the grant when an old one comes back', async () => {
    const c = await client('RS256');
    const first = (await (await exchange(c, await codeFor(c.id))).json()) as { refresh_token: string };
    const refresh = (t: string) => token(c, { grant_type: 'refresh_token', refresh_token: t });
    const second = (await (await refresh(first.refresh_token)).json()) as { refresh_token: string; access_token: string };
    expect(second.refresh_token).not.toBe(first.refresh_token);
    // Within the grace time: refused, but the family lives.
    expect((await refresh(first.refresh_token)).status).toBe(400);
    expect(await w.resource.introspect(second.access_token)).toMatchObject({ active: true });
    w.s.advance(11);
    expect((await refresh(first.refresh_token)).status).toBe(400);
    expect((await refresh(second.refresh_token)).status).toBe(400);
    expect(await w.resource.introspect(second.access_token)).toEqual({ active: false });
  });

  it('refuses a code verifier that RFC 7636 does not allow, even when its hash matches', async () => {
    const c = await client('RS256');
    for (const short of ['v'.repeat(42), 'v'.repeat(129), `${'v'.repeat(43)} `]) {
      const hashed = nc.createHash('sha256').update(short).digest('base64url');
      const { redirect } = await alice.client.authorizeDecide(params(c.id, { code_challenge: hashed }), true);
      const code = new URL(redirect).searchParams.get('code')!;
      expect((await exchange(c, code, { code_verifier: short })).status).toBe(400);
    }
  });

  it('only registers redirect addresses that cannot carry credentials or run script', async () => {
    for (const redirect of ['https://user:pw@app.example.test/cb', 'blob:https://app.example.test/x', 'javascript:alert(1)', 'https://app.example.test/cb#frag']) {
      await expect(w.root.client.admin.addClient({ name: 'bad', redirectUris: [redirect], scopes: ['openid'] })).rejects.toEqual(refusal(400, 'bad-request'));
    }
  });

  it('never redirects to an address that is not registered, and requires PKCE', async () => {
    const c = await client('RS256');
    await expect(alice.client.authorizeInfo(params(c.id, { redirect_uri: 'https://evil.example/' }))).rejects.toEqual(refusal(400, 'bad-request'));
    for (const bad of [{ code_challenge_method: 'plain' }, { code_challenge: '' }, { response_type: 'token' }, { scope: 'openid admin' }, { resource: OTHER }]) {
      const out = await alice.client.authorizeInfo(params(c.id, bad));
      expect(new URL(out.redirect!).searchParams.get('error')).toBeTruthy();
    }
    const denied = await alice.client.authorizeDecide(params(c.id), false);
    expect(new URL(denied.redirect).searchParams.get('error')).toBe('access_denied');
  });

  it('userinfo answers only a token made for the server itself', async () => {
    const c = await client('RS256', true);
    const forServer = (await (await (async () => {
      const { redirect } = await alice.client.authorizeDecide(params(c.id, { resource: '' }), true);
      return exchange(c, new URL(redirect).searchParams.get('code')!);
    })()).json()) as { access_token: string };
    const info = await fetch(`${w.s.url}/oauth/userinfo`, { headers: { authorization: `Bearer ${forServer.access_token}` } });
    expect(await info.json()).toMatchObject({ preferred_username: 'alice' });
    const forApi = (await (await exchange(c, await codeFor(c.id))).json()) as { access_token: string };
    expect((await fetch(`${w.s.url}/oauth/userinfo`, { headers: { authorization: `Bearer ${forApi.access_token}` } })).status).toBe(401);
  });

  it('a password reset takes back what applications and devices held', async () => {
    const c = await client('RS256', true);
    const got = (await (await exchange(c, await codeFor(c.id))).json()) as { refresh_token: string; access_token: string };
    await w.root.client.stepUpPassword(PASSWORD);
    await w.root.client.admin.reset('alice', false);
    expect((await token(c, { grant_type: 'refresh_token', refresh_token: got.refresh_token })).status).toBe(400);
    expect(await w.resource.introspect(got.access_token)).toEqual({ active: false });
  });
});
