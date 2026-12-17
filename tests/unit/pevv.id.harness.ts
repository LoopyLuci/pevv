/**
 * Shared by the PEVV ID tests: a real server on a random loopback port with a clock the test can move, a fetch that keeps
 * cookies like a browser, and a software WebAuthn authenticator. Every value is made up.
 */
import { vi } from 'vitest';
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { ready } from '@serenity-kit/opaque';
import { AccountClient, type Ceremony } from '@/pevv/id/client/account';
import { MachineClient } from '@/pevv/id/client/machine';
import { App } from '@/pevv/id/server/app';
import { defaultConfig, type Config } from '@/pevv/id/server/config';
import { Db } from '@/pevv/id/server/db';
import { Keys, newKeyFile, type KeyFile } from '@/pevv/id/server/keys';
import type { Message } from '@/pevv/id/server/mail';
import { createInvite } from '@/pevv/id/server/routes/admin';
import { listen } from '@/pevv/id/server/server';
import { totpAt } from '@/pevv/totp';

const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
/** ML-DSA in `node:crypto` arrived in 24.7; the server needs it. */
export const NODE_OK = major > 24 || (major === 24 && minor >= 7);

// Every sign-in here runs the real 64 MiB password hash, several per test; the 5 s default is too tight on a loaded machine.
vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

export const PASSWORD = 'correct horse battery staple (test only)';

let cachedKeys: string | undefined;
/** Key generation (RSA among them) once per test file; each server gets its own copy. */
async function keyFile(issuer: string): Promise<KeyFile> {
  await ready;
  cachedKeys ??= JSON.stringify(newKeyFile(issuer, Math.floor(Date.now() / 1000)));
  return JSON.parse(cachedKeys) as KeyFile;
}

export type Transport = (url: string, init?: RequestInit) => Promise<Response>;

/** `fetch` for a server with a test certificate (global `fetch` takes no CA). */
export const trusting = (caFile: string): Transport => {
  const ca = fs.readFileSync(caFile);
  return (url, init = {}) => new Promise((done, fail) => {
    const headers = Object.fromEntries(new Headers(init.headers));
    const req = https.request(url, { method: init.method ?? 'GET', headers, ca, agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const out = new Headers();
        for (const [k, v] of Object.entries(res.headers)) for (const x of [v ?? []].flat()) out.append(k, x);
        done(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 0, headers: out }));
      });
    });
    req.on('error', fail);
    req.end(init.body === undefined || init.body === null ? undefined : String(init.body));
  });
};

export interface TestServer {
  /** `fetch` that trusts this server's test certificate, if it has one. */
  transport: Transport;
  app: App;
  url: string;
  dir: string;
  mails: Message[];
  /** Move the server's clock. */
  advance(seconds: number): void;
  now(): number;
  /** Deliver what is queued and return the token in the newest link mailed to `to`. */
  mailedToken(to: string): Promise<string>;
  browser(): Browser;
  program(): AccountClient;
  machine(): MachineClient;
  invite(o?: { admin?: boolean; email?: string }): string;
  close(): Promise<void>;
}

export async function startServer(o: { mail?: boolean; config?: Partial<Config>; addressLimit?: number; uiDir?: string } = {}): Promise<TestServer> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pevv-id-test-'));
  const config: Config = { ...defaultConfig('http://localhost:1'), ...o.config };
  let offset = 0;
  const now = () => Math.floor(Date.now() / 1000) + offset;
  const mails: Message[] = [];
  const app = new App({
    db: new Db(path.join(dir, 'id.sqlite')),
    keys: new Keys(await keyFile(config.issuer)),
    config,
    mailer: o.mail ? { send: async (m) => { mails.push(m); } } : null,
    clock: now,
    addressLimit: o.addressLimit ?? 100_000,
  });
  const running = await listen(app, { listen: 'localhost:0', uiDir: o.uiDir ?? null });
  const at = new URL(running.url);
  app.config.issuer = `${at.protocol}//localhost:${at.port}`;
  const url = app.config.issuer;
  const transport: Transport = config.tlsCert ? trusting(config.tlsCert) : (u, i) => fetch(u, i);
  return {
    app, url, dir, mails, transport,
    advance: (s) => { offset += s; },
    now,
    mailedToken: async (to) => {
      await app.mail?.drain();
      const m = [...mails].reverse().find((x) => x.to === to && /#[A-Za-z0-9_-]{20,}/.test(x.text));
      if (!m) throw new Error(`no link was mailed to ${to}`);
      return /#([A-Za-z0-9_-]{20,})/.exec(m.text)![1]!;
    },
    browser: () => new Browser(url, transport),
    program: () => new AccountClient({ baseUrl: url, mode: 'bearer' }),
    machine: () => new MachineClient({ issuer: url, now }),
    invite: (i = {}) => createInvite(app, i),
    close: async () => {
      await running.close();
      await app.mail?.drain();
      app.db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** A page served by the server: cookies are kept and `Origin` is sent on anything that changes something. */
export class Browser {
  readonly jar = new Map<string, string>();
  readonly client: AccountClient;

  constructor(readonly origin: string, private readonly transport: Transport = (u, i) => fetch(u, i)) {
    this.client = new AccountClient({ baseUrl: origin, mode: 'cookie', fetch: (u, i) => this.fetch(u, i) });
  }

  async fetch(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    if (this.jar.size) headers.set('cookie', [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '));
    if ((init.method ?? 'GET') !== 'GET' && !headers.has('origin')) headers.set('origin', this.origin);
    const r = await this.transport(url, { ...init, headers });
    for (const c of r.headers.getSetCookie()) {
      const [pair = ''] = c.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i), value = pair.slice(i + 1);
      if (value) this.jar.set(name, value); else this.jar.delete(name);
    }
    return r;
  }
}

/** Register an account through the real protocol. */
export async function makeUser(s: TestServer, name: string, o: { admin?: boolean; email?: string; password?: string } = {}): Promise<Browser> {
  const b = s.browser();
  await b.client.register({ name, password: o.password ?? PASSWORD, invite: s.invite(o), ...(o.email ? { email: o.email } : {}) });
  await b.client.login(name, o.password ?? PASSWORD);
  return b;
}

/** The code an authenticator app would show at the server's time. */
export const codeFor = (s: TestServer, secret: string): Promise<string> => totpAt({ secret }, s.now() * 1000);

// ---- a software WebAuthn authenticator ----

type Cbor = number | string | Uint8Array | Map<Cbor, Cbor>;

function head(major_: number, n: number): number[] {
  if (n < 24) return [(major_ << 5) | n];
  if (n < 256) return [(major_ << 5) | 24, n];
  if (n < 65536) return [(major_ << 5) | 25, n >> 8, n & 255];
  return [(major_ << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

function cbor(v: Cbor): Buffer {
  if (typeof v === 'number') return Buffer.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === 'string') return Buffer.concat([Buffer.from(head(3, Buffer.byteLength(v))), Buffer.from(v)]);
  if (v instanceof Uint8Array) return Buffer.concat([Buffer.from(head(2, v.length)), v]);
  return Buffer.concat([Buffer.from(head(5, v.size)), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

const sha256 = (b: Uint8Array | string) => nc.createHash('sha256').update(b).digest();
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64url');

export class Authenticator {
  private readonly credentials = new Map<string, nc.KeyObject>();
  counter = 1;
  /** Whether it checks the person (PIN or fingerprint). */
  userVerified = true;

  /** COSE algorithm: -7 ES256 (what keys on sale use), -49 ML-DSA-65. */
  constructor(private readonly origin: string, private readonly alg: -7 | -49 = -7) {}

  private authData(rpId: string, attested?: Buffer): Buffer {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter++);
    const flags = 0x01 | (this.userVerified ? 0x04 : 0) | (attested ? 0x40 : 0);
    return Buffer.concat([sha256(rpId), Buffer.from([flags]), counter, ...(attested ? [attested] : [])]);
  }

  private clientData(type: string, challenge: string): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  readonly create: Ceremony = async (options) => {
    const o = options as { challenge: string; rp: { id: string }; pubKeyCredParams: { alg: number }[] };
    if (!o.pubKeyCredParams.some((p) => p.alg === this.alg)) throw new Error('the server does not offer this algorithm');
    const id = nc.randomBytes(32);
    let cose: Map<Cbor, Cbor>;
    let privateKey: nc.KeyObject;
    if (this.alg === -7) {
      const pair = nc.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      privateKey = pair.privateKey;
      const jwk = pair.publicKey.export({ format: 'jwk' });
      cose = new Map<Cbor, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]);
    } else {
      const pair = nc.generateKeyPairSync('ml-dsa-65' as 'ed25519');
      privateKey = pair.privateKey;
      const der = pair.publicKey.export({ format: 'der', type: 'spki' });
      cose = new Map<Cbor, Cbor>([[1, 7], [3, -49], [-1, der.subarray(der.length - 1952)]]);
    }
    this.credentials.set(b64(id), privateKey);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(id.length);
    const attested = Buffer.concat([Buffer.alloc(16), length, id, cbor(cose)]);
    const attestationObject = cbor(new Map<Cbor, Cbor>([['fmt', 'none'], ['attStmt', new Map()], ['authData', this.authData(o.rp.id, attested)]]));
    return {
      id: b64(id), rawId: b64(id), type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: b64(this.clientData('webauthn.create', o.challenge)), attestationObject: b64(attestationObject), transports: ['usb'] },
    };
  };

  readonly get: Ceremony = async (options) => {
    const o = options as { challenge: string; rpId: string; allowCredentials?: { id: string }[] };
    const id = o.allowCredentials?.length ? o.allowCredentials.map((c) => c.id).find((c) => this.credentials.has(c)) : [...this.credentials.keys()][0];
    if (!id) throw new Error('no credential for this request');
    const clientData = this.clientData('webauthn.get', o.challenge);
    const authData = this.authData(o.rpId);
    const signed = Buffer.concat([authData, sha256(clientData)]);
    const signature = nc.sign(this.alg === -7 ? 'sha256' : null, signed, this.credentials.get(id)!);
    return {
      id, rawId: id, type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: b64(clientData), authenticatorData: b64(authData), signature: b64(signature) },
    };
  };
}
