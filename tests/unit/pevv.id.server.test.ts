// @vitest-environment node
/** PEVV ID as a program: transport security, the command line, and what may open a connection. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { listen, clientIp } from '@/pevv/id/server/server';
import { NODE_OK, startServer, type TestServer } from './pevv.id.harness';
import { buildId } from '../../scripts/build-id.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'pevv-id-cli-'));
const certDir = tmp();
const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', path.join(certDir, 'key.pem'), '-out', path.join(certDir, 'cert.pem')]);
const HAVE_CERT = made.status === 0;
// A skipped suite runs no `afterAll`.
if (!NODE_OK || !HAVE_CERT) fs.rmSync(certDir, { recursive: true, force: true });

afterAll(() => fs.rmSync(certDir, { recursive: true, force: true }));

/** The result of one TLS handshake with the given key-exchange groups. */
function handshake(port: number, o: tls.ConnectionOptions): Promise<string> {
  return new Promise((done) => {
    const socket = tls.connect({ host: 'localhost', port, servername: 'localhost', ca: fs.readFileSync(path.join(certDir, 'cert.pem')), ...o }, () => {
      done(socket.getProtocol() ?? '');
      socket.end();
    });
    socket.on('error', () => done('refused'));
  });
}

describe.skipIf(!NODE_OK || !HAVE_CERT)('TLS with a hybrid post-quantum key exchange', () => {
  const config = { tlsCert: path.join(certDir, 'cert.pem'), tlsKey: path.join(certDir, 'key.pem') };

  it('accepts only the hybrid group by default: no downgrade to a classical one or to TLS 1.2', async () => {
    const s = await startServer({ config });
    const port = Number(new URL(s.url).port);
    try {
      expect(await handshake(port, { ecdhCurve: 'X25519MLKEM768' })).toBe('TLSv1.3');
      expect(await handshake(port, {})).toBe('TLSv1.3');
      expect(await handshake(port, { ecdhCurve: 'X25519' })).toBe('refused');
      expect(await handshake(port, { ecdhCurve: 'prime256v1:secp384r1' })).toBe('refused');
      expect(await handshake(port, { maxVersion: 'TLSv1.2' })).toBe('refused');
      // And the API works over it, with a Secure __Host- cookie scheme.
      const body = await new Promise<string>((done, fail) => {
        https.get(`${s.url}/api/v1/config`, { ca: fs.readFileSync(config.tlsCert), agent: false }, (r: IncomingMessage) => {
          let out = '';
          r.on('data', (c) => { out += c; });
          r.on('end', () => done(`${r.headers['strict-transport-security']} ${out}`));
        }).on('error', fail);
      });
      expect(body).toContain('max-age=31536000');
      expect(body).toContain(s.url);
    } finally {
      await s.close();
    }
  });

  it('allows classical clients only when told to', async () => {
    const s = await startServer({ config: { ...config, allowClassicalTls: true } });
    const port = Number(new URL(s.url).port);
    try {
      expect(await handshake(port, { ecdhCurve: 'X25519' })).toBe('TLSv1.3');
      expect(await handshake(port, { ecdhCurve: 'X25519MLKEM768' })).toBe('TLSv1.3');
      expect(await handshake(port, { maxVersion: 'TLSv1.2' })).toBe('refused');
    } finally {
      await s.close();
    }
  });
});

describe.skipIf(!NODE_OK)('listening', () => {
  let s: TestServer;
  beforeAll(async () => { s = await startServer(); });
  afterAll(async () => { await s.close(); });

  it('refuses plain HTTP beyond this machine', async () => {
    await expect(listen(s.app, { listen: '0.0.0.0:0' })).rejects.toThrow(/refusing plain HTTP/);
  });

  it('takes a client address from a header only if it came through the trusted proxy', () => {
    const req = (peer: string) => ({ socket: { remoteAddress: peer }, headers: { 'x-forwarded-for': '203.0.113.9, 198.51.100.7' } }) as unknown as IncomingMessage;
    expect(clientIp(s.app, req('10.0.0.2'))).toBe('10.0.0.2');
    Object.assign(s.app.config, { behindProxy: true, trustedProxy: '10.0.0.2' });
    expect(clientIp(s.app, req('10.0.0.2'))).toBe('198.51.100.7');
    expect(clientIp(s.app, req('::ffff:10.0.0.2'))).toBe('198.51.100.7');
    expect(clientIp(s.app, req('10.0.0.3'))).toBe('10.0.0.3');
  });

  it('refuses a large body', async () => {
    const r = await fetch(`${s.url}/api/v1/login/start`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: 'x'.repeat(70_000) }) });
    expect(r.status).toBe(413);
  });

  it('limits sign-in requests per address', async () => {
    const limited = await startServer({ addressLimit: 3 });
    try {
      const hit = () => fetch(`${limited.url}/api/v1/login/passkey/options`, { method: 'POST' }).then((r) => r.status);
      expect([await hit(), await hit(), await hit(), await hit()]).toEqual([200, 200, 200, 429]);
    } finally {
      await limited.close();
    }
  });
});

describe.skipIf(!NODE_OK)('the built program', () => {
  let dir = '';
  let bin = '';
  let data = '';
  const run = (...args: string[]) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });

  // Made here: the body of a skipped suite still runs, its hooks do not.
  beforeAll(async () => {
    dir = tmp();
    bin = path.join(dir, 'pevv-id.mjs');
    data = path.join(dir, 'data');
    await buildId(bin);
  }, 60_000);
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('initialises, invites, rotates, checks its audit log, backs up and serves', async () => {
    const init = run('init', '--data', data, '--issuer', 'http://localhost:8470');
    expect(init.status).toBe(0);
    const pin = /[0-9a-f]{64}/.exec(init.stdout)![0];
    expect(run('init', '--data', data, '--issuer', 'http://localhost:8470').status).toBe(2);
    expect(run('init', '--data', path.join(dir, 'b'), '--issuer', 'http://id.example.test').status).toBe(1);

    expect(run('invite', '--data', data, '--admin').stdout).toMatch(/^http:\/\/localhost:8470\/register#[A-Za-z0-9_-]{43}\s*$/);
    expect(run('keys', 'rotate', '--data', data).status).toBe(0);
    expect(run('fingerprint', '--data', data).stdout.trim()).toBe(pin);

    const head = path.join(dir, 'head.json');
    fs.writeFileSync(head, run('audit', 'head', '--data', data).stdout);
    const verify = run('audit', 'verify', '--data', data, '--head', head);
    expect(verify.stdout).toContain('intact');
    expect(verify.status).toBe(0);

    const backup = path.join(dir, 'backup.sqlite');
    expect(run('backup', '--data', data, '--out', backup).status).toBe(0);
    expect(fs.statSync(backup).size).toBeGreaterThan(0);
    expect(run('backup', '--data', data, '--out', backup).status).toBe(2);
    expect(run('admin', 'reset', '--data', data, '--user', 'nobody').status).toBe(1);
    expect(run('--unknown').status).toBe(2);

    const child = spawn(process.execPath, [bin, 'serve', '--data', data, '--listen', '127.0.0.1:0'], { stdio: ['ignore', 'pipe', 'ignore'] });
    try {
      const at = await new Promise<string>((done, fail) => {
        let out = '';
        child.stdout.on('data', (c) => {
          out += c;
          const m = /on (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
          if (m) done(m[1]!);
        });
        child.on('exit', () => fail(new Error('the server stopped')));
      });
      const set = (await (await fetch(`${at}/.well-known/pevv-id`)).json()) as { keys: unknown[] };
      expect(set.keys).toHaveLength(2);
    } finally {
      child.kill();
      await new Promise((done) => child.on('exit', done));
    }
  }, 60_000);
});

describe('network boundary', () => {
  it('only the host layer and the identity client and server open connections, and the vault does not import the identity code', () => {
    const root = path.resolve('src/pevv');
    const files = (fs.readdirSync(root, { recursive: true }) as string[]).filter((f) => /\.tsx?$/.test(f)).map((f) => f.replace(/\\/g, '/'));
    const network = /\bfetch\s*\(|new WebSocket|XMLHttpRequest|RTCPeerConnection|sendBeacon|EventSource|from 'node:(http|https|net|tls|dgram)'/;
    const importsId = /from '(@\/pevv\/|(\.\.?\/)+)id\//;
    const open = files.filter((f) => !/^(host|id\/client|id\/server)\//.test(f) && network.test(fs.readFileSync(path.join(root, f), 'utf8')));
    const linked = files.filter((f) => !f.startsWith('id/') && importsId.test(fs.readFileSync(path.join(root, f), 'utf8')));
    expect(files.length).toBeGreaterThan(40);
    expect(open).toEqual([]);
    expect(linked).toEqual([]);
  });
});
