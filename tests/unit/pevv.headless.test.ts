// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { newKdf } from '@/pevv/crypto';
import { emptyEntry, type EntryData, type VaultFile } from '@/pevv/model';
import { addUsbKey, createVault, decryptAll, putEntry, unlockWithPassword, unlockWithUsbKey, type Session } from '@/pevv/vault';
import { HeadlessError, HeadlessVault, parseRef, type VaultStorage } from '@/pevv/headless/core';
import { handle } from '@/pevv/headless/protocol';
import { provision } from '@/pevv/headless/provision';
import { buildHeadless } from '../../scripts/build-headless.mjs';

// Every value here is made up for the tests.
const PASSWORD = 'correct horse battery staple (test only)';
const SECRET_DB = 'postgres://test-user:test-pass-9f3@db.test/app';

const envItem = (env: string, name: string, value: string): EntryData => ({ ...emptyEntry('env'), title: name, name, value, env });

async function makeVault(): Promise<{ file: VaultFile; session: Session; keyText: string }> {
  const created = await createVault(PASSWORD, await newKdf('standard', true));
  let file = created.file;
  const session = created.session;
  let { meta } = await decryptAll(file, session);
  meta = { ...meta, environments: ['dev', 'prod', 'other'], activeEnv: 'dev', projectEnv: { 'project:api': 'prod' } };
  const add = async (d: EntryData) => { const o = await putEntry(file, session, meta, null, d); file = o.file; meta = o.meta; };
  await add(envItem('dev', 'DATABASE_URL', 'postgres://dev.test/app'));
  await add(envItem('dev', 'LOG_LEVEL', 'debug'));
  await add(envItem('prod', 'DATABASE_URL', SECRET_DB));
  await add(envItem('prod', 'API_TOKEN', 'test-token-prod-1'));
  await add(envItem('other', 'OTHER_ONLY', 'test-other-1'));
  await add({ ...emptyEntry('note'), title: 'Mail DKIM example.test', notes: '-----BEGIN TEST KEY-----\nabc\n-----END TEST KEY-----' });
  await add({ ...emptyEntry('login'), title: 'Relay account', username: 'relay', password: 'test-relay-pass-1' });
  await add({ ...emptyEntry('passkey'), title: 'a passkey', passkeyPrivateKey: 'test-private-key-material' });
  const out = await addUsbKey(file, session, meta, 'test node', 'unlock');
  return { file: out.file, session, keyText: out.text };
}

class MemoryStorage implements VaultStorage {
  constructor(public text: string) {}
  async read() { return this.text; }
  async write(text: string, expectRev: number) {
    if ((JSON.parse(this.text) as VaultFile).rev !== expectRev) throw new HeadlessError('conflict', 'moved');
    this.text = text;
  }
}

describe('headless core', () => {
  it('unlocks with a key file or the password, and refuses anything else', async () => {
    const { file, keyText } = await makeVault();
    const s = new MemoryStorage(JSON.stringify(file));
    await expect(HeadlessVault.open(s, { kind: 'key-file', text: keyText })).resolves.toBeTruthy();
    await expect(HeadlessVault.open(s, { kind: 'password', password: PASSWORD })).resolves.toBeTruthy();
    await expect(HeadlessVault.open(s, { kind: 'password', password: 'wrong' })).rejects.toMatchObject({ code: 'wrong-credentials' });
    const other = JSON.stringify({ format: 'luciverse.pevvkey', v: 1, vault: 'x', secret: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' });
    await expect(HeadlessVault.open(s, { kind: 'key-file', text: other })).rejects.toMatchObject({ code: 'wrong-credentials' });
    await expect(HeadlessVault.open(s, { kind: 'key-file', text: 'nonsense' })).rejects.toMatchObject({ code: 'bad-request' });
    await expect(HeadlessVault.open(new MemoryStorage('{}'), { kind: 'key-file', text: keyText })).rejects.toMatchObject({ code: 'bad-vault' });
  });

  it('merges projects and environments like `pevv run`, and only hands out what was named', async () => {
    const { file, keyText } = await makeVault();
    const v = await HeadlessVault.open(new MemoryStorage(JSON.stringify(file)), { kind: 'key-file', text: keyText });
    expect((await v.env()).vars).toEqual({ DATABASE_URL: 'postgres://dev.test/app', LOG_LEVEL: 'debug' });
    expect((await v.env({ projects: ['api'] })).vars).toEqual({ DATABASE_URL: SECRET_DB, API_TOKEN: 'test-token-prod-1' });
    // a later source wins a clash
    expect((await v.env({ projects: ['api'], envs: ['dev'] })).vars.DATABASE_URL).toBe('postgres://dev.test/app');
    expect((await v.env({ envs: ['prod'], only: ['API_TOKEN'] })).vars).toEqual({ API_TOKEN: 'test-token-prod-1' });
    await expect(v.env({ envs: ['prod'], only: ['NOPE'] })).rejects.toMatchObject({ code: 'not-found' });
    await expect(v.env({ envs: ['nope'] })).rejects.toMatchObject({ code: 'not-found' });
    await expect(v.env({ envs: ['bad name!'] })).rejects.toMatchObject({ code: 'bad-request' });
    const n = await v.names({ envs: ['prod'] });
    expect(n.names).toEqual(['API_TOKEN', 'DATABASE_URL']);
    expect(JSON.stringify(n)).not.toContain('test-token');
  });

  it('reads single values by reference and never reaches passkey material', async () => {
    const { file, keyText } = await makeVault();
    const v = await HeadlessVault.open(new MemoryStorage(JSON.stringify(file)), { kind: 'key-file', text: keyText });
    expect(await v.get('env:prod/DATABASE_URL')).toBe(SECRET_DB);
    expect(await v.get('env:LOG_LEVEL')).toBe('debug');
    expect(await v.get('item:Mail DKIM example.test')).toContain('BEGIN TEST KEY');
    expect(await v.get('item:Relay account')).toBe('test-relay-pass-1');
    expect(await v.get('item:Relay account#username')).toBe('relay');
    await expect(v.get('item:a passkey')).rejects.toMatchObject({ code: 'not-found' });
    await expect(v.get('item:Relay account#passkeyPrivateKey')).rejects.toMatchObject({ code: 'bad-request' });
    await expect(v.get('env:prod/MISSING')).rejects.toMatchObject({ code: 'not-found' });
    for (const bad of ['', 'x', 'env:', 'env:prod/', 'env:bad env/X', 'item:', 'item:T#nofield', 5, null]) expect(() => parseRef(bad)).toThrow();
    expect((await v.status()).entries).toBe(7);
  });

  it('writes only when asked to, keeps history, and a second reader sees the change', async () => {
    const { file, keyText } = await makeVault();
    const s = new MemoryStorage(JSON.stringify(file));
    const ro = await HeadlessVault.open(s, { kind: 'key-file', text: keyText });
    await expect(ro.set('env:prod/NEW', 'x')).rejects.toMatchObject({ code: 'read-only' });
    const rw = await HeadlessVault.open(s, { kind: 'key-file', text: keyText }, { writable: true });
    const rev = (await rw.status()).rev;
    expect((await rw.set('env:prod/NEW_VAR', 'test-new-1')).rev).toBe(rev + 1);
    await rw.set('env:brand-new-env/X', 'test-x');
    await rw.set('item:Relay account#password', 'test-relay-pass-2');
    await rw.set('item:Fresh key', 'test-fresh', 'apikey');
    await rw.set('item:Fresh note', 'text');
    await expect(rw.set('env:prod/X', 5)).rejects.toMatchObject({ code: 'bad-request' });
    await expect(rw.set('env:prod/X', 'a'.repeat(300_000))).rejects.toMatchObject({ code: 'bad-request' });
    // the read-only session (a different process in real life) sees all of it without being told
    expect((await ro.env({ envs: ['prod'] })).vars.NEW_VAR).toBe('test-new-1');
    expect((await ro.env({ envs: ['brand-new-env'] })).vars.X).toBe('test-x');
    expect(await ro.get('item:Fresh key')).toBe('test-fresh');
    // and it is a normal vault: the password opens it in a plain client, with the old password value in history
    const f2 = JSON.parse(s.text) as VaultFile;
    const dec = await decryptAll(f2, await unlockWithPassword(f2, PASSWORD));
    const login = dec.entries.find((e) => e.title === 'Relay account')!;
    expect(login.password).toBe('test-relay-pass-2');
    expect(login.history.some((h) => h.value === 'test-relay-pass-1')).toBe(true);
    expect(dec.meta.environments).toContain('brand-new-env');
    expect(dec.warnings).toEqual([]);
  });

  it('refuses a write when the file moved under it, and locks when the key changed', async () => {
    const { file, keyText } = await makeVault();
    const s = new MemoryStorage(JSON.stringify(file));
    const rw = await HeadlessVault.open(s, { kind: 'key-file', text: keyText }, { writable: true });
    const real = s.write.bind(s);
    s.write = async (_t, _r) => real(s.text, (JSON.parse(s.text) as VaultFile).rev + 1);
    await expect(rw.set('env:dev/A', 'b')).rejects.toMatchObject({ code: 'conflict' });
    s.write = real;
    // the file is replaced by another vault: refused
    const other = await makeVault();
    s.text = JSON.stringify(other.file);
    await expect(rw.status()).rejects.toMatchObject({ code: 'bad-vault' });
    // lock() drops access
    rw.lock();
    await expect(rw.status()).rejects.toMatchObject({ code: 'locked' });
  });
});

describe('protocol', () => {
  it('answers one JSON line per request and never echoes what it was sent', async () => {
    const { file, keyText } = await makeVault();
    const v = await HeadlessVault.open(new MemoryStorage(JSON.stringify(file)), { kind: 'key-file', text: keyText }, { writable: true });
    const ask = async (o: unknown) => (await handle(v, typeof o === 'string' ? o : JSON.stringify(o))).res;
    expect(await ask({ id: 1, op: 'hello' })).toMatchObject({ id: 1, ok: true, protocol: 'pevv-headless/1', writable: true });
    expect(await ask({ id: 'a', op: 'env', envs: ['prod'] })).toMatchObject({ id: 'a', ok: true, vars: { API_TOKEN: 'test-token-prod-1' } });
    expect(await ask({ id: 3, op: 'get', ref: 'env:prod/API_TOKEN' })).toEqual({ id: 3, ok: true, value: 'test-token-prod-1' });
    const set = await ask({ id: 4, op: 'set', ref: 'env:prod/FROM_PROTO', value: 'test-secret-from-proto' });
    expect(set).toMatchObject({ ok: true }); expect(JSON.stringify(set)).not.toContain('test-secret-from-proto');
    expect(await ask({ op: 'get', ref: 'env:prod/FROM_PROTO' })).toMatchObject({ value: 'test-secret-from-proto' });
    for (const bad of ['not json', '[]', '{"op":5}', { op: 'nope' }, { op: 'env', envs: 'prod' }, { op: 'set', ref: 'env:A', value: 'x', kind: 'login' }, { op: 'get', ref: 'env:prod/MISSING' }]) {
      const r = await ask(bad) as { ok: boolean; error: { code: string; message: string } };
      expect(r.ok).toBe(false);
      expect(r.error.code).toMatch(/bad-request|not-found/);
    }
    expect(JSON.stringify(await ask({ op: 'get', ref: 'item:Relay account#nofield', value: 'test-leak-check' }))).not.toContain('test-leak-check');
    expect((await handle(v, ' '.repeat(1024 * 1024 + 1))).res).toMatchObject({ ok: false, error: { code: 'bad-request' } });
    expect(await handle(v, '{"op":"lock"}')).toMatchObject({ quit: true });
    expect(await ask({ op: 'env' })).toMatchObject({ ok: false, error: { code: 'locked' } });
  });
});

describe('provision (scoped service vault)', () => {
  it('copies only what was named, opens only with its own key file, and leaves the master alone', async () => {
    const m = await makeVault();
    const dec = await decryptAll(m.file, m.session);
    const r = await provision(dec, { envs: ['prod'], items: ['Mail DKIM example.test'], name: 'mail node' });
    expect(r.copied).toBe(3);
    expect(r.file.slots.map((s) => s.type)).toEqual(['usb-key']);
    expect(r.file.id).not.toBe(m.file.id);
    const sess = await unlockWithUsbKey(r.file, r.keyText);
    const d2 = await decryptAll(r.file, sess);
    expect(d2.warnings).toEqual([]);
    expect(d2.meta.environments).toEqual(['prod']);
    expect(d2.entries.map((e) => e.title).sort()).toEqual(['API_TOKEN', 'DATABASE_URL', 'Mail DKIM example.test']);
    const flat = JSON.stringify(d2.entries);
    expect(flat).not.toContain('test-relay-pass-1');
    expect(flat).not.toContain('test-other-1');
    expect(flat).not.toContain('postgres://dev.test');
    // the master key file does not open it, and neither does the master password
    await expect(unlockWithUsbKey(r.file, m.keyText)).rejects.toBeTruthy();
    await expect(unlockWithPassword(r.file, PASSWORD)).rejects.toBeTruthy();
    // the headless reader opens it with its key file
    const h = await HeadlessVault.open(new MemoryStorage(JSON.stringify(r.file)), { kind: 'key-file', text: r.keyText });
    expect((await h.env({ envs: ['prod'] })).vars.DATABASE_URL).toBe(SECRET_DB);
    await expect(h.get('item:Relay account')).rejects.toMatchObject({ code: 'not-found' });
    // master untouched
    const again = await decryptAll(m.file, m.session);
    expect(again.entries.length).toBe(dec.entries.length);
    await expect(provision(dec, { envs: ['nope'], items: [], name: 'x' })).rejects.toMatchObject({ code: 'not-found' });
    await expect(provision(dec, { envs: [], items: ['nope'], name: 'x' })).rejects.toMatchObject({ code: 'not-found' });
    await expect(provision(dec, { envs: [], items: [], name: 'x' })).rejects.toMatchObject({ code: 'bad-request' });
  });
});

// The real program: built to one file and run as a child process, the way another project runs it.
describe('pevv-headless program', () => {
  let dir = '';
  let bundle = '';
  let vaultPath = '';
  let keyPath = '';
  let badKeyPath = '';

  function run(args: string[], input = '', env: Record<string, string> = {}): Promise<{ code: number; out: string; err: string }> {
    return new Promise((resolve) => {
      const c = spawn(process.execPath, [bundle, ...args], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
      let out = '', err = '';
      c.stdout.on('data', (d: Buffer) => (out += d.toString()));
      c.stderr.on('data', (d: Buffer) => (err += d.toString()));
      c.on('close', (code) => resolve({ code: code ?? -1, out, err }));
      c.stdin.end(input);
    });
  }

  beforeAll(async () => {
    const base = process.env.PEVV_TEST_TMP ?? os.tmpdir();
    fs.mkdirSync(base, { recursive: true });
    dir = fs.mkdtempSync(path.join(base, 'pevv-headless-'));
    bundle = await buildHeadless(path.join(dir, 'pevv-headless.mjs'));
    const m = await makeVault();
    vaultPath = path.join(dir, 'vault.json');
    keyPath = path.join(dir, 'node.pevvkey');
    badKeyPath = path.join(dir, 'bad.pevvkey');
    fs.writeFileSync(vaultPath, JSON.stringify(m.file), { mode: 0o600 });
    fs.writeFileSync(keyPath, m.keyText, { mode: 0o600 });
    fs.writeFileSync(badKeyPath, JSON.stringify({ format: 'luciverse.pevvkey', v: 1, vault: 'x', secret: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' }), { mode: 0o600 });
  }, 60_000);

  afterAll(() => { if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

  it('env and names print what was asked for, in two formats', async () => {
    const a = ['--vault', vaultPath, '--key-file', keyPath];
    const j = await run(['env', ...a, '--project', 'api']);
    expect(j.code).toBe(0);
    expect(JSON.parse(j.out)).toEqual({ DATABASE_URL: SECRET_DB, API_TOKEN: 'test-token-prod-1' });
    const d = await run(['env', ...a, '--env', 'prod', '--only', 'API_TOKEN', '--format', 'dotenv']);
    expect(d.out).toContain('API_TOKEN=');
    expect(d.out).not.toContain('DATABASE_URL');
    const n = await run(['names', ...a, '--env', 'prod']);
    expect(JSON.parse(n.out)).toEqual(['API_TOKEN', 'DATABASE_URL']);
    expect(n.out).not.toContain('test-token');
    expect((await run(['get', 'env:prod/API_TOKEN', ...a])).out).toBe('test-token-prod-1');
  }, 30_000);

  it('fails closed: wrong key, no key, missing vault and unknown names all exit non-zero and print no secret', async () => {
    const bad = await run(['env', '--vault', vaultPath, '--key-file', badKeyPath]);
    expect(bad.code).toBe(3);
    const none = await run(['env', '--vault', vaultPath]);
    expect(none.code).toBe(2);
    const gone = await run(['env', '--vault', path.join(dir, 'nope.json'), '--key-file', keyPath]);
    expect(gone.code).not.toBe(0);
    const nf = await run(['get', 'env:prod/MISSING', '--vault', vaultPath, '--key-file', keyPath]);
    expect(nf.code).toBe(4);
    for (const r of [bad, none, gone, nf]) expect(r.out + r.err).not.toMatch(/test-token|test-pass|test-relay/);
    expect((await run(['bogus', '--vault', vaultPath, '--key-file', keyPath])).code).toBe(2);
  }, 30_000);

  it('run hands the variables to the child only, with its exit code, and says which names it replaced', async () => {
    const a = ['--vault', vaultPath, '--key-file', keyPath];
    const script = 'process.stdout.write(String((process.env.API_TOKEN||"").length)+","+(process.env.DATABASE_URL===process.argv[1]?"same":"differs"))';
    const ok = await run(['run', ...a, '--env', 'prod', '--', process.execPath, '-e', script, '--', SECRET_DB], '', { DATABASE_URL: 'parent-value' });
    expect(ok.code).toBe(0);
    expect(ok.out).toBe(`${'test-token-prod-1'.length},same`);
    expect(ok.err).toContain('replaces 1 variable(s): DATABASE_URL');
    expect(ok.err).not.toContain(SECRET_DB);
    const exit = await run(['run', ...a, '--', process.execPath, '-e', 'process.exit(7)']);
    expect(exit.code).toBe(7);
    expect((await run(['run', ...a, '--', 'definitely-not-a-program-xyz'])).code).toBe(127);
  }, 30_000);

  it('serve speaks the line protocol and set writes the file atomically', async () => {
    const lines = [{ id: 1, op: 'hello' }, { id: 2, op: 'env', envs: ['dev'] }, { id: 3, op: 'set', ref: 'env:dev/FROM_SERVE', value: 'test-serve-1' }, { id: 4, op: 'get', ref: 'env:dev/FROM_SERVE' }, { id: 5, op: 'lock' }, { id: 6, op: 'hello' }];
    const r = await run(['serve', '--vault', vaultPath, '--key-file', keyPath, '--writable'], `${lines.map((l) => JSON.stringify(l)).join('\n')}\n`);
    expect(r.code).toBe(0);
    const res = r.out.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(res.map((x) => x.id)).toEqual([1, 2, 3, 4, 5]);
    expect(res[3]).toMatchObject({ value: 'test-serve-1' });
    expect(fs.readdirSync(dir).filter((f) => f.endsWith('.tmp') || f.endsWith('.lock'))).toEqual([]);
    const after = await run(['get', 'env:dev/FROM_SERVE', '--vault', vaultPath, '--key-file', keyPath]);
    expect(after.out).toBe('test-serve-1');
    // read-only serve refuses
    const ro = await run(['serve', '--vault', vaultPath, '--key-file', keyPath], `${JSON.stringify({ id: 1, op: 'set', ref: 'env:dev/Z', value: 'q' })}\n`);
    expect(JSON.parse(ro.out)).toMatchObject({ ok: false, error: { code: 'read-only' } });
    expect((await run(['serve', '--vault', vaultPath, '--password-stdin'])).code).toBe(2);
  }, 30_000);

  it('set takes the value from stdin, and a password can come from an environment variable', async () => {
    const a = ['--vault', vaultPath, '--password-env', 'PEVV_TEST_PW'];
    const w = await run(['set', 'item:Relay account#password', ...a], 'test-relay-pass-3\n', { PEVV_TEST_PW: PASSWORD });
    expect(w.code).toBe(0);
    expect((await run(['get', 'item:Relay account', ...a], '', { PEVV_TEST_PW: PASSWORD })).out).toBe('test-relay-pass-3');
    expect((await run(['get', 'item:Relay account', ...a], '', { PEVV_TEST_PW: 'wrong' })).code).toBe(3);
    expect((await run(['get', 'item:Relay account', '--vault', vaultPath, '--password-stdin'], `${PASSWORD}\n`)).out).toBe('test-relay-pass-3');
  }, 60_000);

  it('provision writes a new vault and key file, never overwrites, and the node opens it', async () => {
    const out = path.join(dir, 'svc.json'), key = path.join(dir, 'svc.pevvkey');
    const p = await run(['provision', '--vault', vaultPath, '--key-file', keyPath, '--out', out, '--key-out', key, '--env', 'prod', '--name', 'svc']);
    expect(p.code).toBe(0);
    const g = await run(['env', '--vault', out, '--key-file', key, '--env', 'prod']);
    expect(JSON.parse(g.out).DATABASE_URL).toBe(SECRET_DB);
    expect((await run(['env', '--vault', out, '--key-file', keyPath, '--env', 'prod'])).code).toBe(3);
    const again = await run(['provision', '--vault', vaultPath, '--key-file', keyPath, '--out', out, '--key-out', key, '--env', 'prod']);
    expect(again.code).not.toBe(0);
    expect(fs.readFileSync(key, 'utf8')).toContain('luciverse.pevvkey');
  }, 60_000);
});
