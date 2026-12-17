// @vitest-environment node
/** PEVV ID against a running server: accounts, sign-in, second factors, recovery, administration, organisations, audit. */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { nobleSuite } from '@/pevv/id/shared/noble';
import { trustedKeys } from '@/pevv/id/shared/keyset';
import * as audit from '@/pevv/id/server/audit';
import { nodeSuite } from '@/pevv/id/server/suite';
import { Authenticator, codeFor, makeUser, NODE_OK, PASSWORD, startServer, type Browser, type TestServer } from './pevv.id.harness';

const NEW_PASSWORD = 'another made-up passphrase (test only)';
const refusal = (status: number, code: string) => expect.objectContaining({ status, code });

/** Turn on an authenticator app for a signed-in browser; returns its secret and the recovery codes. */
async function addTotp(s: TestServer, b: Browser): Promise<{ secret: string; codes: string[] }> {
  const { secret } = await b.client.totpBegin();
  const { recoveryCodes } = await b.client.totpConfirm(await codeFor(s, secret));
  // The next code must be a new one.
  s.advance(30);
  return { secret, codes: recoveryCodes! };
}

describe.skipIf(!NODE_OK)('accounts and sign-in', () => {
  let s: TestServer;
  beforeEach(async () => { s = await startServer(); });
  afterEach(async () => { await s.close(); });

  it('registers with an invitation and signs in without the password reaching the server', async () => {
    const seen: string[] = [];
    const b = s.browser();
    const real = b.fetch.bind(b);
    b.fetch = async (url, init) => { seen.push(String(init?.body ?? '')); return real(url, init); };

    const made = await b.client.register({ name: 'alice', password: PASSWORD, invite: s.invite({ admin: true }) });
    expect(made.account).toMatchObject({ name: 'alice', role: 'admin' });
    const signed = await b.client.login('ALICE', PASSWORD);
    expect(signed.state).toBe('full');
    expect((await b.client.session()).account.name).toBe('alice');
    expect(seen.join(' ')).not.toContain(PASSWORD);
    expect(seen.join(' ')).not.toContain('correct horse');

    // The session is in an HttpOnly cookie, never in the reply body.
    expect(signed).not.toHaveProperty('token');
    expect(b.jar.get('pevv_id')).toMatch(/^pvs_/);
    await b.client.logout();
    await expect(b.client.session()).rejects.toEqual(refusal(401, 'unauthorized'));
  });

  it('gives a program a bearer token, and a page none', async () => {
    await makeUser(s, 'alice');
    const program = s.program();
    await program.login('alice', PASSWORD);
    expect((await program.session()).account.name).toBe('alice');

    const page = s.browser();
    await expect(page.client.call('POST', '/api/v1/login/passkey/finish', { token: true })).rejects.toEqual(refusal(403, 'forbidden'));
  });

  it('refuses a wrong password and an unknown name the same way', async () => {
    await makeUser(s, 'alice');
    await expect(s.browser().client.login('alice', 'not the password')).rejects.toEqual(refusal(401, 'credentials'));
    await expect(s.browser().client.login('nobody', 'not the password')).rejects.toEqual(refusal(401, 'credentials'));
  });

  it('limits guessing per address, and lets the owner’s known browser through', async () => {
    const owner = await makeUser(s, 'alice');
    const stranger = s.browser();
    for (let i = 0; i < 5; i++) await expect(stranger.client.login('alice', `guess ${i}`)).rejects.toEqual(refusal(401, 'credentials'));
    await expect(stranger.client.login('alice', PASSWORD)).rejects.toEqual(refusal(429, 'too-many-attempts'));
    // Same address, but a browser that signed in before is counted apart.
    await owner.client.logout();
    expect((await owner.client.login('alice', PASSWORD)).state).toBe('full');
  });

  it('keeps registration to the invited', async () => {
    const invite = s.invite();
    await expect(s.browser().client.register({ name: 'mallory', password: PASSWORD })).rejects.toEqual(refusal(403, 'invite'));
    await s.browser().client.register({ name: 'alice', password: PASSWORD, invite });
    await expect(s.browser().client.register({ name: 'bob', password: PASSWORD, invite })).rejects.toEqual(refusal(403, 'invite'));
    await expect(s.browser().client.register({ name: 'Alice', password: PASSWORD, invite: s.invite() })).rejects.toEqual(refusal(409, 'name-taken'));
    for (const name of ['admin', '../x', 'a b', 'repo.git']) {
      await expect(s.browser().client.register({ name, password: PASSWORD, invite: s.invite() })).rejects.toEqual(refusal(400, 'bad-name'));
    }
    s.advance(8 * 86_400);
    await expect(s.browser().client.register({ name: 'late', password: PASSWORD, invite: s.invite() })).resolves.toBeTruthy();
  });

  it('refuses a change that does not come from its own pages', async () => {
    const b = await makeUser(s, 'alice');
    const cookie = `pevv_id=${b.jar.get('pevv_id')}`;
    const post = (headers: Record<string, string>) => fetch(`${s.url}/api/v1/account`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ displayName: 'x' }) });
    expect((await post({ cookie })).status).toBe(403);
    expect((await post({ cookie, origin: 'https://evil.example' })).status).toBe(403);
    expect((await post({ cookie, origin: s.url })).status).toBe(200);
    // A cookie session's token does not work as a bearer token, nor a form post as JSON.
    expect((await post({ authorization: `Bearer ${b.jar.get('pevv_id')}`, origin: s.url })).status).toBe(401);
    expect((await fetch(`${s.url}/api/v1/account`, { method: 'POST', headers: { cookie, origin: s.url, 'content-type': 'text/plain' }, body: '{"displayName":"x"}' })).status).toBe(415);
    expect((await fetch(`${s.url}/api/v1/session`, { headers: { cookie, 'pevv-protocol': 'pevv-id/9' } })).status).toBe(400);
  });

  it('ends sessions when they are old or idle', async () => {
    const b = await makeUser(s, 'alice');
    s.advance(3601);
    await expect(b.client.session()).rejects.toEqual(refusal(401, 'unauthorized'));
    await b.client.login('alice', PASSWORD);
    for (let i = 0; i < 13; i++) { await b.client.session().catch(() => undefined); s.advance(3500); }
    await expect(b.client.session()).rejects.toEqual(refusal(401, 'unauthorized'));
  });

  it('changing the password ends other sessions and old API tokens', async () => {
    const a = await makeUser(s, 'alice', { admin: true });
    const { secret } = await a.client.admin.saveAudience({ id: 'https://api.example.test', scopes: ['read'] });
    expect(secret).toMatch(/^pvs_aud_/);
    const { token } = await a.client.createApiToken({ name: 'ci', audience: 'https://api.example.test', scopes: ['read'] });
    const other = s.program();
    await other.login('alice', PASSWORD);
    await a.client.changePassword(NEW_PASSWORD);
    await expect(other.session()).rejects.toEqual(refusal(401, 'unauthorized'));
    expect((await a.client.session()).state).toBe('full');
    expect((await a.client.apiTokens()).tokens).toHaveLength(0);
    expect(token).toMatch(/^pvt_/);
    await expect(s.browser().client.login('alice', PASSWORD)).rejects.toEqual(refusal(401, 'credentials'));
    expect((await s.browser().client.login('alice', NEW_PASSWORD)).state).toBe('full');
  });

  it('stores no password, token or authenticator secret in clear', async () => {
    const b = await makeUser(s, 'alice');
    const { secret, codes } = await addTotp(s, b);
    const dump = JSON.stringify(['accounts', 'sessions', 'recovery_codes', 'invites', 'known_devices'].map((t) => s.app.db.all(`SELECT * FROM ${t}`)));
    for (const clear of [PASSWORD, secret, codes[0]!, b.jar.get('pevv_id')!, b.jar.get('pevv_dev')!]) expect(dump).not.toContain(clear);
  });
});

describe.skipIf(!NODE_OK)('second factors', () => {
  let s: TestServer;
  beforeEach(async () => { s = await startServer(); });
  afterEach(async () => { await s.close(); });

  it('an authenticator app: required at sign-in, each code once, step-up for changes', async () => {
    const b = await makeUser(s, 'alice');
    // Long after signing in, adding a factor needs proof again; with no factor that is the password.
    s.advance(301);
    await expect(b.client.totpBegin()).rejects.toEqual(refusal(403, 'step-up-required'));
    await expect(b.client.stepUpPassword('wrong')).rejects.toEqual(refusal(401, 'credentials'));
    await b.client.stepUpPassword(PASSWORD);

    const elsewhere = s.program();
    await elsewhere.login('alice', PASSWORD);
    const { secret, uri } = await b.client.totpBegin();
    expect(uri).toContain(`secret=${secret}`);
    await expect(b.client.totpConfirm('000000')).rejects.toEqual(refusal(401, 'bad-factor'));
    const code = await codeFor(s, secret);
    const added = await b.client.totpConfirm(code);
    expect(added.recoveryCodes).toHaveLength(10);
    // Turning on a second factor ends the sessions that never passed it.
    await expect(elsewhere.session()).rejects.toEqual(refusal(401, 'unauthorized'));

    const again = s.browser();
    const first = await again.client.login('alice', PASSWORD);
    expect(first.state).toBe('mfa');
    expect(first.account).toEqual({ name: 'alice' });
    const half = again.jar.get('pevv_id');
    for (const call of [() => again.client.sessions(), () => again.client.factors(), () => again.client.totpBegin()]) {
      await expect(call()).rejects.toEqual(refusal(401, 'second-factor'));
    }
    // The code used to set it up cannot be used again.
    await expect(again.client.totp(code)).rejects.toEqual(refusal(401, 'bad-factor'));
    s.advance(30);
    const next = await codeFor(s, secret);
    expect((await again.client.totp(next)).state).toBe('full');
    expect(again.jar.get('pevv_id')).not.toBe(half);
    expect((await fetch(`${s.url}/api/v1/session`, { headers: { cookie: `pevv_id=${half}` } })).status).toBe(401);

    const third = s.browser();
    await third.client.login('alice', PASSWORD);
    await expect(third.client.totp(next)).rejects.toEqual(refusal(401, 'bad-factor'));
    // With a factor, the password alone no longer steps up.
    s.advance(301);
    await expect(again.client.stepUpPassword(PASSWORD)).rejects.toEqual(refusal(403, 'use-factor'));
  });

  it('limits guessing a second factor', async () => {
    const b = await makeUser(s, 'alice');
    const { secret } = await addTotp(s, b);
    const thief = s.browser();
    await thief.client.login('alice', PASSWORD);
    for (let i = 0; i < 5; i++) await expect(thief.client.totp('000000')).rejects.toEqual(refusal(401, 'bad-factor'));
    await expect(thief.client.totp(await codeFor(s, secret))).rejects.toEqual(refusal(429, 'too-many-attempts'));
  });

  it('recovery codes work once', async () => {
    const b = await makeUser(s, 'alice');
    const { codes } = await addTotp(s, b);
    const one = s.browser();
    await one.client.login('alice', PASSWORD);
    expect((await one.client.recoveryCode(codes[0]!)).state).toBe('full');
    expect((await one.client.factors()).recoveryLeft).toBe(9);
    const two = s.browser();
    await two.client.login('alice', PASSWORD);
    await expect(two.client.recoveryCode(codes[0]!)).rejects.toEqual(refusal(401, 'bad-factor'));
  });

  it.each<[-7 | -49, string]>([[-7, 'ES256'], [-49, 'ML-DSA-65']])('a security key (%i, %s) as second factor and as passkey', async (alg) => {
    const b = await makeUser(s, 'alice');
    const key = new Authenticator(s.url, alg);
    const added = await b.client.addSecurityKey('test key', key.create);
    expect(added.recoveryCodes).toHaveLength(10);

    const second = s.browser();
    expect((await second.client.login('alice', PASSWORD)).state).toBe('mfa');
    expect((await second.client.securityKey(key.get)).state).toBe('full');

    const passwordless = s.browser();
    expect((await passwordless.client.loginPasskey(key.get)).state).toBe('full');
    expect((await passwordless.client.session()).account.name).toBe('alice');
  });

  it('refuses a passkey that did not check the person, a page on another origin, and a cloned counter', async () => {
    const b = await makeUser(s, 'alice');
    const key = new Authenticator(s.url);
    await b.client.addSecurityKey('test key', key.create);

    key.userVerified = false;
    await expect(s.browser().client.loginPasskey(key.get)).rejects.toEqual(refusal(401, 'webauthn'));
    key.userVerified = true;

    const phished = new Authenticator('https://evil.example');
    Object.assign(phished, { credentials: (key as unknown as { credentials: unknown }).credentials });
    await expect(s.browser().client.loginPasskey(phished.get)).rejects.toEqual(refusal(401, 'webauthn'));

    await s.browser().client.loginPasskey(key.get);
    key.counter = 1;
    await expect(s.browser().client.loginPasskey(key.get)).rejects.toEqual(refusal(401, 'webauthn'));
  });

  it('removing the last factor takes the recovery codes with it', async () => {
    const b = await makeUser(s, 'alice');
    const { secret } = await addTotp(s, b);
    s.advance(301);
    await expect(b.client.totpRemove()).rejects.toEqual(refusal(403, 'step-up-required'));
    // With a factor, proving it again is the step-up.
    await b.client.totp(await codeFor(s, secret));
    await b.client.totpRemove();
    expect(await b.client.factors()).toMatchObject({ totp: false, passkeys: 0, recoveryLeft: 0 });
    expect((await s.browser().client.login('alice', PASSWORD)).state).toBe('full');
  });
});

describe.skipIf(!NODE_OK)('email and recovery', () => {
  let s: TestServer;
  beforeEach(async () => { s = await startServer({ mail: true }); });
  afterEach(async () => { await s.close(); });

  const verified = async (name: string): Promise<Browser> => {
    const email = `${name}@example.test`;
    const b = s.browser();
    await b.client.register({ name, email, password: PASSWORD, invite: s.invite() });
    await b.client.verifyEmail(await s.mailedToken(email));
    await b.client.login(name, PASSWORD);
    return b;
  };

  it('asks for a confirmed address before the first sign-in', async () => {
    const b = s.browser();
    const made = await b.client.register({ name: 'alice', email: 'alice@example.test', password: PASSWORD, invite: s.invite() });
    expect(made.verifyEmail).toBe(true);
    await expect(b.client.login('alice', PASSWORD)).rejects.toEqual(refusal(403, 'email-unverified'));
    const token = await s.mailedToken('alice@example.test');
    await b.client.verifyEmail(token);
    await expect(b.client.verifyEmail(token)).rejects.toEqual(refusal(403, 'link'));
    expect((await b.client.login('alice', PASSWORD)).state).toBe('full');
  });

  it('resets a password by mail, still asking for the second factor, once', async () => {
    const b = await verified('alice');
    const { secret } = await addTotp(s, b);
    const lost = s.browser();
    await lost.client.requestRecovery('alice@example.test');
    const token = await s.mailedToken('alice@example.test');

    expect(await lost.client.recoveryInfo(token)).toMatchObject({ name: 'alice', needsFactor: true });
    await expect(lost.client.recover(token, NEW_PASSWORD)).rejects.toEqual(refusal(401, 'second-factor'));
    await expect(lost.client.recover(token, NEW_PASSWORD, { code: '000000' })).rejects.toEqual(refusal(401, 'bad-factor'));
    await lost.client.recover(token, NEW_PASSWORD, { code: await codeFor(s, secret) });

    await expect(b.client.session()).rejects.toEqual(refusal(401, 'unauthorized'));
    await expect(lost.client.recover(token, PASSWORD, { code: '000000' })).rejects.toEqual(refusal(403, 'link'));
    expect((await s.browser().client.login('alice', NEW_PASSWORD)).state).toBe('mfa');
  });

  it('says nothing about whether an account exists, and expires links', async () => {
    await verified('alice');
    const before = s.mails.length;
    await s.browser().client.requestRecovery('nobody@example.test');
    await s.app.mail!.drain();
    expect(s.mails.length).toBe(before);
    await s.browser().client.requestRecovery('alice');
    const token = await s.mailedToken('alice@example.test');
    s.advance(1801);
    await expect(s.browser().client.recover(token, NEW_PASSWORD)).rejects.toEqual(refusal(403, 'link'));
  });

  it('an administrator’s reset can drop lost factors; the administrator never gets the link when it can be mailed', async () => {
    const admin = s.browser();
    await admin.client.register({ name: 'root1', email: 'root1@example.test', password: PASSWORD, invite: s.invite({ admin: true }) });
    await admin.client.verifyEmail(await s.mailedToken('root1@example.test'));
    await admin.client.login('root1', PASSWORD);
    const b = await verified('alice');
    await addTotp(s, b);
    s.advance(301);
    await admin.client.stepUpPassword(PASSWORD);

    const out = await admin.client.admin.reset('alice', true);
    expect(out).toEqual({ mailed: true });
    const token = await s.mailedToken('alice@example.test');
    await s.browser().client.recover(token, NEW_PASSWORD);
    expect((await s.browser().client.login('alice', NEW_PASSWORD)).state).toBe('full');
  });
});

describe.skipIf(!NODE_OK)('administration, organisations and the audit log', () => {
  let s: TestServer;
  let root: Browser;
  beforeAll(async () => { s = await startServer(); root = await makeUser(s, 'root1', { admin: true }); });
  afterAll(async () => { await s.close(); });

  it('keeps the admin routes to administrators with a fresh proof', async () => {
    const b = await makeUser(s, 'alice');
    await expect(b.client.admin.users()).rejects.toEqual(refusal(403, 'forbidden'));
    expect((await root.client.admin.users()).users.map((u) => u.name)).toContain('alice');
    s.advance(301);
    await expect(root.client.admin.setRole('alice', 'admin')).rejects.toEqual(refusal(403, 'step-up-required'));
    await root.client.stepUpPassword(PASSWORD);
    await expect(root.client.admin.setRole('root1', 'user')).rejects.toEqual(refusal(409, 'conflict'));
    await expect(root.client.admin.setDisabled('root1', true)).rejects.toEqual(refusal(409, 'conflict'));
    await expect(root.client.deleteAccount()).rejects.toEqual(refusal(409, 'conflict'));
  });

  it('disabling an account ends its sessions and stops sign-in', async () => {
    const b = await makeUser(s, 'bob');
    await root.client.stepUpPassword(PASSWORD);
    await root.client.admin.setDisabled('bob', true);
    await expect(b.client.session()).rejects.toEqual(refusal(401, 'unauthorized'));
    await expect(s.browser().client.login('bob', PASSWORD)).rejects.toEqual(refusal(401, 'credentials'));
    await root.client.admin.setDisabled('bob', false);
    expect((await s.browser().client.login('bob', PASSWORD)).state).toBe('full');
  });

  it('never gives a deleted name to someone else', async () => {
    const b = await makeUser(s, 'carol');
    await b.client.deleteAccount();
    await expect(s.browser().client.register({ name: 'carol', password: PASSWORD, invite: s.invite() })).rejects.toEqual(refusal(409, 'name-taken'));
  });

  it('keeps organisations to their members and owners', async () => {
    const owner = await makeUser(s, 'dana');
    const member = await makeUser(s, 'erin');
    const stranger = await makeUser(s, 'finn');
    await owner.client.createOrg('acme');
    await owner.client.setOrgMember('acme', 'erin', 'member');
    await owner.client.setTeam('acme', 'dev');
    await owner.client.setTeamMember('acme', 'dev', 'erin', true);
    await expect(owner.client.setTeamMember('acme', 'dev', 'finn', true)).rejects.toEqual(refusal(400, 'bad-request'));
    expect((await member.client.org('acme')).teams).toEqual([{ name: 'dev', members: ['erin'] }]);
    await expect(stranger.client.org('acme')).rejects.toEqual(refusal(404, 'not-found'));
    await expect(member.client.setOrgMember('acme', 'finn', 'member')).rejects.toEqual(refusal(403, 'forbidden'));
    await expect(owner.client.setOrgMember('acme', 'dana', '')).rejects.toEqual(refusal(409, 'conflict'));
    await expect(owner.client.deleteAccount()).rejects.toEqual(refusal(409, 'conflict'));
    await owner.client.setOrgMember('acme', 'erin', '');
    await expect(member.client.org('acme')).rejects.toEqual(refusal(404, 'not-found'));
    await expect(owner.client.createOrg('erin')).rejects.toEqual(refusal(409, 'name-taken'));
  });

  it('notices an altered or shortened audit log', () => {
    const keys = trustedKeys(nodeSuite, s.app.keys.keySet(s.url), s.url, [s.app.keys.pin]);
    expect(keys.size).toBe(1);
    // A client's own implementation verifies the same head.
    const head = audit.signedHead(s.app.db, nodeSuite, s.app.keys.signer, s.now());
    expect(audit.verify(s.app.db, nobleSuite, keys, head)).toBeNull();

    const row = s.app.db.get<{ id: number; target: string }>('SELECT id, target FROM audit WHERE id = 2')!;
    s.app.db.run("UPDATE audit SET target = 'someone-else' WHERE id = ?", row.id);
    expect(audit.verify(s.app.db, nodeSuite, keys)).toContain('altered');
    s.app.db.run('UPDATE audit SET target = ? WHERE id = ?', row.target, row.id);
    expect(audit.verify(s.app.db, nodeSuite, keys)).toBeNull();

    s.app.db.run('DELETE FROM audit WHERE id = ?', head.id);
    expect(audit.verify(s.app.db, nodeSuite, keys, head)).toContain('no longer contains');
  });
});
