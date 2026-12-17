// @vitest-environment node
/**
 * The point of the whole thing: `git push` over HTTP with no password prompt. A real git, the real
 * `git-credential-pevv`, a smart-HTTP server that accepts PEVV ID tokens, and an identity server that speaks only the
 * hybrid post-quantum key exchange. Skipped unless the helper is built (`cargo build` in clients/rust/pevv-id).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile, spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { ResourceServer } from '@/pevv/id/client/resource';
import { makeUser, NODE_OK, PASSWORD, startServer, type Browser, type TestServer } from './pevv.id.harness';

const HELPER = process.env.PEVV_ID_HELPER ?? path.resolve('clients/rust/pevv-id/target/debug', process.platform === 'win32' ? 'git-credential-pevv.exe' : 'git-credential-pevv');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pevv-id-git-'));
const at = (...p: string[]) => path.join(root, ...p);
const cert = at('cert.pem');
const HAVE = fs.existsSync(HELPER) && spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', at('key.pem'), '-out', cert]).status === 0;

// A skipped suite runs no `afterAll`.
if (!NODE_OK || !HAVE) fs.rmSync(root, { recursive: true, force: true });

const sentinel = at('prompted.log');
const env: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_CONFIG_GLOBAL: at('gitconfig'), GIT_CONFIG_NOSYSTEM: '1', GIT_ASKPASS: at('askpass.sh'), SSH_ASKPASS: at('askpass.sh'),
  PEVV_ID_HOME: at('helper'), NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1',
  GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.test', GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.test',
};

interface Run { code: number; out: string; err: string }
const run = (cmd: string, args: string[], o: { cwd?: string; input?: string; shell?: boolean } = {}): Promise<Run> =>
  new Promise((done) => {
    const child = execFile(cmd, args, { env, cwd: o.cwd ?? root, shell: o.shell ?? false, timeout: 60_000 }, (e, out, err) => {
      done({ code: e ? (typeof e.code === 'number' ? e.code : 1) : 0, out: String(out), err: String(err) });
    });
    // A program that exits without reading its input closes the pipe first; that EPIPE is not a test result
    // (the exit code and output above are), so it must not surface as an unhandled error.
    child.stdin?.on('error', (e: NodeJS.ErrnoException) => { if (e.code !== 'EPIPE') throw e; });
    child.stdin?.end(o.input ?? '');
  });
const git = (args: string[], cwd?: string) => run('git', args, cwd ? { cwd } : {});

/** `git http-backend` behind a check of the PEVV ID token, which is all a resource server has to add. */
function gitServer(projects: string, resource: () => ResourceServer, seen: string[]): http.Server {
  return http.createServer((req, res) => {
    void (async () => {
      const auth = req.headers.authorization ?? '';
      const bearer = /^Bearer (\S+)$/.exec(auth)?.[1];
      const basic = /^Basic (\S+)$/.exec(auth)?.[1];
      const token = bearer ?? (basic ? Buffer.from(basic, 'base64').toString().split(':').slice(1).join(':') : '');
      let user = '';
      try {
        const claims = await resource().verify(token);
        const push = (req.url ?? '').includes('git-receive-pack');
        if (claims.scope.split(' ').includes(push ? 'repo:write' : 'repo:read')) user = claims.name;
        if (user) seen.push(`${bearer ? 'Bearer' : 'Basic'} ${user}`);
      } catch { /* refused below */ }
      if (!user) {
        res.writeHead(401, { 'www-authenticate': 'Basic realm="git"' });
        res.end();
        return;
      }
      const [pathname = '', query = ''] = (req.url ?? '').split('?');
      const backend = spawn('git', ['http-backend'], {
        env: {
          ...env, GIT_PROJECT_ROOT: projects, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: pathname, QUERY_STRING: query, REQUEST_METHOD: req.method,
          CONTENT_TYPE: req.headers['content-type'] ?? '', REMOTE_USER: user, GIT_PROTOCOL: String(req.headers['git-protocol'] ?? ''),
          HTTP_CONTENT_ENCODING: String(req.headers['content-encoding'] ?? ''),
          ...(req.headers['content-length'] ? { CONTENT_LENGTH: req.headers['content-length'] } : {}),
        },
      });
      req.pipe(backend.stdin);
      const chunks: Buffer[] = [];
      backend.stdout.on('data', (c: Buffer) => chunks.push(c));
      backend.on('close', () => {
        const all = Buffer.concat(chunks);
        const end = all.indexOf('\r\n\r\n');
        const headers: Record<string, string> = {};
        let status = 200;
        for (const line of all.subarray(0, end).toString().split('\r\n')) {
          const i = line.indexOf(':');
          if (i < 0) continue;
          const [k, v] = [line.slice(0, i).toLowerCase(), line.slice(i + 1).trim()];
          if (k === 'status') status = Number(v.split(' ')[0]);
          else headers[k] = v;
        }
        res.writeHead(status, headers);
        res.end(all.subarray(end + 4));
      });
    })();
  });
}

describe.skipIf(!NODE_OK || !HAVE)('git with git-credential-pevv', () => {
  let s: TestServer;
  let admin: Browser;
  let alice: Browser;
  let server: http.Server;
  let remote = '';
  let origin = '';
  const seen: string[] = [];
  const asked = () => (fs.existsSync(sentinel) ? fs.readFileSync(sentinel, 'utf8') : '');

  beforeAll(async () => {
    fs.writeFileSync(at('askpass.sh'), `#!/bin/sh\necho asked >> "${sentinel.replace(/\\/g, '/')}"\necho wrong-password\n`, { mode: 0o755 });
    fs.writeFileSync(at('gitconfig'), '[init]\n\tdefaultBranch = main\n');
    fs.mkdirSync(at('projects'));
    expect((await git(['init', '--bare', at('projects', 'repo.git')])).code).toBe(0);
    expect((await git(['config', 'http.receivepack', 'true'], at('projects', 'repo.git'))).code).toBe(0);

    s = await startServer({ config: { tlsCert: cert, tlsKey: at('key.pem') } });
    const holder: { resource?: ResourceServer } = {};
    server = gitServer(at('projects'), () => holder.resource!, seen);
    await new Promise<void>((ok) => server.listen(0, 'localhost', ok));
    origin = `http://localhost:${(server.address() as { port: number }).port}`;
    remote = `${origin}/repo.git`;
    admin = await makeUser(s, 'root1', { admin: true });
    await admin.client.admin.saveAudience({ id: origin, scopes: ['repo:read', 'repo:write'] });
    alice = await makeUser(s, 'alice');
    holder.resource = new ResourceServer({ issuer: s.url, audience: origin, pins: [s.app.keys.pin], fetch: s.transport, now: s.now });
  }, 60_000);

  afterAll(async () => {
    server?.closeAllConnections();
    await new Promise((ok) => server?.close(ok));
    await s?.close();
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('would prompt without the helper (so the tripwire below means something)', async () => {
    const r = await git(['ls-remote', remote]);
    expect(r.code).not.toBe(0);
    expect(asked()).toContain('asked');
    fs.rmSync(sentinel);
  }, 60_000);

  it('enrols through the browser, then clones and pushes without asking anything', async () => {
    const login = spawn(HELPER, ['login', origin, '--issuer', s.url, '--pin', s.app.keys.pin, '--ca', cert, '--name', 'test machine', '--no-browser'], { env });
    let out = '', err = '';
    login.stderr.on('data', (c) => { err += c; });
    const approve = await new Promise<string>((done, fail) => {
      login.stdout.on('data', (c) => {
        out += c;
        const m = /(https:\/\/\S+\/device\?request=([A-Za-z0-9_-]+))\s/.exec(out);
        if (m) done(m[2]!);
      });
      login.on('exit', () => fail(new Error(`login stopped: ${err}`)));
    });
    expect(await alice.client.pendingDevice({ request: approve })).toMatchObject({ name: 'test machine', audience: origin, loopback: true });
    const { redirect } = await alice.client.approveDevice({ request: approve, approve: true });
    expect((await fetch(redirect!)).status).toBe(200);
    expect(await new Promise((done) => login.on('close', done)), err).toBe(0);

    // The two commands the helper printed are the whole git setup.
    const commands = out.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('git config '));
    expect(commands).toHaveLength(2);
    for (const c of commands) expect((await run(c, [], { shell: true })).code, c).toBe(0);

    expect((await git(['clone', remote, at('clone')])).code).toBe(0);
    fs.writeFileSync(at('clone', 'readme.txt'), 'hello from a test\n');
    for (const args of [['add', '.'], ['commit', '-m', 'first'], ['push', 'origin', 'HEAD:main']]) {
      const r = await git(args, at('clone'));
      expect(r.code, r.err).toBe(0);
    }
    expect((await git(['log', '--format=%s', 'main'], at('projects', 'repo.git'))).out.trim()).toBe('first');
    expect(asked()).toBe('');
    expect(seen.length).toBeGreaterThan(0);
    expect(new Set(seen.map((x) => x.split(' ')[1]))).toEqual(new Set(['alice']));
    // The token never lands in git's configuration or the clone.
    for (const f of [at('gitconfig'), at('clone', '.git', 'config')]) expect(fs.readFileSync(f, 'utf8')).not.toContain('pv1.');
  }, 90_000);

  it('answers older git with a password, other hosts not at all, and never a host over plain http', async () => {
    const host = new URL(origin).host;
    const get = (input: string) => run(HELPER, ['get'], { input });
    const old = await get(`protocol=http\nhost=${host}\n\n`);
    expect(old.out).toMatch(/^username=alice\npassword=pv1\.[\w.-]+\npassword_expiry_utc=\d+\n$/);
    const other = await get('protocol=https\nhost=example.test\n\n');
    expect(other).toMatchObject({ code: 0, out: '' });
    const injected = await get(`protocol=http\nhost=${host}\r\nhost=example.test\n\n`);
    expect(injected.out).toBe('quit=1\n');
    // git offering to erase does not delete the device key.
    await run(HELPER, ['erase'], { input: `protocol=http\nhost=${host}\n\n` });
    expect((await get(`protocol=http\nhost=${host}\n\n`)).out).toContain('username=alice');
  }, 60_000);

  it('stops without a prompt once the device is revoked', async () => {
    await alice.client.stepUpPassword(PASSWORD);
    const [device] = (await alice.client.devices()).devices;
    await alice.client.revokeDevice(device!.id);
    const r = await git(['fetch'], at('clone'));
    expect(r.code).not.toBe(0);
    expect(r.err).toContain('git-credential-pevv');
    expect(r.err).toMatch(/revoked|no longer enrolled/);
    expect(asked()).toBe('');
  }, 60_000);
});
