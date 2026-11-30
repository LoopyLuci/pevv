/**
 * Direct device sync over WebRTC, with no server (docs/SYNC.md, "Direct link (no server)").
 *
 * The two devices swap their connection descriptions (SDP) as QR codes or pasted text, then talk over one ordered
 * data channel. No server takes part: the ICE configuration has no servers unless the person adds a STUN address
 * (off by default). Only the encrypted vault file is ever sent.
 *
 * Trust, in the order the protocol checks it:
 *  1. A mutual HMAC proof. A device with a vault derives a proof key from its vault key (HKDF-SHA256, info
 *     "pevv-p2p-v1") and proves it with a MAC over the transcript: both fresh nonces and both DTLS fingerprints,
 *     taken from the SDP text. A swapped code or a man in the middle changes the fingerprints, so the proof fails.
 *     A device with no vault has no key and skips this step.
 *  2. Six words derived from the same transcript. Both screens show them and both people confirm. A device with no
 *     vault relies on this step alone.
 *  3. The file: the sealed VaultFile in 16 KiB chunks, checked with SHA-256 over the whole file. The receiver merges
 *     it through the same path as the cloud copy. A receiver that has a vault sends its merged copy back, so both
 *     devices end with the same bytes.
 */
import { EFF_SHORT } from '../words';
import { FrameAssembler, packText, unpackText } from '../qr';
import { type Bytes, b64url, concat, randomBytes, toBytes, unb64url, utf8, wipe } from '../bytes';
import { sha256 } from '../crypto';
import type { VaultFile } from '../model';
import { validateFile } from '../vault';

export type P2pRole = 'offer' | 'answer';
export type P2pPhase =
  | 'gathering' | 'offer-ready' | 'answer-ready' | 'connecting' | 'verifying' | 'words'
  | 'sending' | 'receiving' | 'merging' | 'done' | 'failed' | 'cancelled';

export interface P2pSnapshot {
  role: P2pRole;
  phase: P2pPhase;
  /** The six words, from the `words` phase on. Both screens must show the same ones. */
  words: string[] | null;
  /** Bytes of the file being sent or received, and the file's size. */
  sent: number;
  total: number;
  /** A short code for a failure or a cancel (`proof-failed`, `declined`, `hash-mismatch` ...), else null. */
  error: string | null;
}

/** A failure with a short, stable code. The screen turns each code into a sentence. */
export class P2pError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'P2pError';
  }
}

export type RtcCtor = new (config: RTCConfiguration) => RTCPeerConnection;

export interface P2pTimeouts {
  /** Waiting for the other side's hello or proof. */
  hello: number;
  /** Waiting for the next chunk, or for room in the send buffer. */
  idle: number;
  /** Hashing the whole received file. */
  hash: number;
  /** Waiting for an acknowledgement, or for the start of the other side's file (it may be merging first). */
  ack: number;
  /** Waiting for both people to confirm the six words. */
  confirm: number;
  /** ICE gathering. Whatever was found by then is used. */
  ice: number;
  /** Time a closing channel gets to deliver its last message. */
  grace: number;
}

export const DEFAULT_TIMEOUTS: P2pTimeouts = {
  hello: 30_000, idle: 30_000, hash: 30_000, ack: 120_000, confirm: 300_000, ice: 8_000, grace: 500,
};

export interface P2pDeps {
  /** This device's vault file (ciphertext), or null on a device with no vault yet. */
  localFile(): VaultFile | null;
  /** A copy of the vault key while unlocked, or null. The link wipes the copy once it has derived the proof key. */
  vaultKey(): Uint8Array | null;
  /** Fold a file from the other device in: `reconcileRemote` on a device with a vault, `adoptRemote` on one without. */
  merge(remote: VaultFile): Promise<boolean>;
  /** An optional STUN address (`stun:` or `stuns:`). Off by default, so no server is involved. */
  stun?: string | null;
  onChange?: (s: P2pSnapshot) => void;
  /** Test seams: a stand-in for RTCPeerConnection, and shorter timeouts. */
  rtc?: RtcCtor;
  timeouts?: Partial<P2pTimeouts>;
}

export const CHUNK_BYTES = 16 * 1024;
/** Sending pauses while more than BUFFER_HIGH bytes are queued, and resumes once the queue is under BUFFER_LOW. */
export const BUFFER_HIGH = 1024 * 1024;
export const BUFFER_LOW = 256 * 1024;

const LABEL = 'pevv';
const INFO = 'pevv-p2p-v1';
const MAX_SDP = 256 * 1024;
/** Progress is reported every this many chunks (1 MiB), not on each one. */
const PROGRESS_EVERY = 64;

/* ───────────── connection descriptions as codes ───────────── */

export function webRtcAvailable(): boolean {
  return typeof (globalThis as { RTCPeerConnection?: unknown }).RTCPeerConnection === 'function';
}

/** Refuses anything that is not a session description with a data channel and a DTLS fingerprint. */
export function checkSdp(sdp: string): void {
  if (sdp.length > MAX_SDP || !sdp.startsWith('v=0') || !/^m=application /m.test(sdp) || !/^a=fingerprint:/m.test(sdp)) {
    throw new P2pError('bad-code');
  }
}

/** The QR frames (and the copy text) for a connection description: gzip, base64url, numbered and checksummed. */
export async function sdpFrames(sdp: string): Promise<string[]> {
  checkSdp(sdp);
  return packText(sdp);
}

/** Collects the frames of one code from the camera, an image or pasted text, until the whole set is in. */
export class SdpCollector {
  private readonly asm = new FrameAssembler();

  /** Feed one scanned code, or pasted text holding one or more codes. Returns progress, and the SDP once complete. */
  async feed(raw: string): Promise<{ got: number; need: number; sdp: string | null } | null> {
    let seen: { got: number; need: number; complete: boolean } | null = null;
    for (const token of raw.split(/\s+/)) {
      const r = token ? this.asm.add(token) : null;
      if (r) seen = r;
    }
    if (!seen) return null;
    if (!seen.complete) return { got: seen.got, need: seen.need, sdp: null };
    let sdp: string;
    try {
      sdp = await unpackText(this.asm.frames());
      checkSdp(sdp);
    } catch (e) {
      this.asm.reset();
      throw e;
    }
    return { got: seen.got, need: seen.need, sdp };
  }
}

/* ───────────── transcript, proof, words ───────────── */

const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

export async function sha256Hex(bytes: Bytes): Promise<string> {
  return hex(await sha256(bytes));
}

/** The DTLS fingerprints of an SDP, in the order they appear. Throws `bad-code` when there are none. */
export function fingerprintsOf(sdp: string): string {
  const out: string[] = [];
  for (const line of sdp.split('\n')) {
    const m = /^a=fingerprint:(\S+) ([0-9A-Fa-f:]+)$/.exec(line.trim());
    if (m) out.push(`${m[1]!.toLowerCase()} ${m[2]!.toUpperCase()}`);
  }
  if (!out.length) throw new P2pError('bad-code');
  return out.join(',');
}

export interface Exchange {
  /** The offer and the answer exactly as they were exchanged (both devices hold the same two texts). */
  offerSdp: string;
  answerSdp: string;
  offerNonce: Bytes;
  answerNonce: Bytes;
}

/** The bytes both devices must agree on. Fingerprints and nonces, in a fixed order, so both sides build the same bytes. */
export function transcript(x: Exchange): Bytes {
  return utf8([
    'pevv-p2p-v1/transcript',
    fingerprintsOf(x.offerSdp),
    fingerprintsOf(x.answerSdp),
    b64url(x.offerNonce),
    b64url(x.answerNonce),
  ].join('\n'));
}

/** The proof key: HKDF-SHA256 of the vault key, info "pevv-p2p-v1". Only a holder of the vault key can make it. */
export async function proofKey(vaultKey: Uint8Array): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', toBytes(vaultKey), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(INFO) }, ikm, 256);
  return crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

/** The MAC for `role` over the transcript. The role label stops one side's proof from being sent back as the other's. */
const proofInput = (role: P2pRole, tx: Uint8Array): Bytes => concat(utf8(`pevv-p2p-v1/proof/${role}\n`), tx);

export async function proofMac(key: CryptoKey, role: P2pRole, tx: Uint8Array): Promise<Bytes> {
  return toBytes(await crypto.subtle.sign('HMAC', key, proofInput(role, tx)));
}

export async function proofCheck(key: CryptoKey, role: P2pRole, tx: Uint8Array, mac: Bytes): Promise<boolean> {
  return crypto.subtle.verify('HMAC', key, mac, proofInput(role, tx));
}

/** Six words from the transcript (about 62 bits, from the EFF short list). Both screens derive the same words. */
export async function sixWords(tx: Uint8Array): Promise<string[]> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', concat(utf8('pevv-p2p-v1/words\n'), tx)));
  const view = new DataView(digest.buffer);
  return Array.from({ length: 6 }, (_, i) => EFF_SHORT[view.getUint32(4 * i) % EFF_SHORT.length]!);
}

/* ───────────── chunks and the whole-file check ───────────── */

/** Cuts the file into 16 KiB chunks (views, not copies). The last one may be shorter. */
export function chunkBytes(bytes: Bytes): Bytes[] {
  const out: Bytes[] = [];
  for (let o = 0; o < bytes.byteLength; o += CHUNK_BYTES) out.push(bytes.subarray(o, Math.min(bytes.byteLength, o + CHUNK_BYTES)));
  return out;
}

export interface FileHead {
  size: number;
  chunks: number;
  /** SHA-256 of the whole file, lowercase hex. */
  sha256: string;
}

/** Puts received chunks back together. `finish` checks the count, the size and the SHA-256 of the whole file. */
export class Reassembly {
  private readonly parts: Bytes[] = [];
  private got = 0;

  constructor(readonly head: FileHead) {}

  get received(): number {
    return this.got;
  }

  add(chunk: Bytes): void {
    const n = this.parts.length;
    const want = Math.min(CHUNK_BYTES, this.head.size - n * CHUNK_BYTES);
    if (n >= this.head.chunks || chunk.byteLength !== want) throw new P2pError('bad-chunk');
    this.parts.push(chunk);
    this.got += chunk.byteLength;
  }

  async finish(): Promise<Bytes> {
    if (this.parts.length !== this.head.chunks || this.got !== this.head.size) throw new P2pError('bad-chunk');
    const out = new Uint8Array(new ArrayBuffer(this.head.size));
    let o = 0;
    for (const c of this.parts) {
      out.set(c, o);
      o += c.byteLength;
    }
    if (await sha256Hex(out) !== this.head.sha256) throw new P2pError('hash-mismatch');
    return out;
  }
}

/* ───────────── STUN address (off by default) ───────────── */

export const STUN_KEY = 'lv-pevv-p2p-stun';
const STUN_URL = /^stuns?:(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?$/;

export function validStunUrl(url: string): boolean {
  return url.length <= 255 && STUN_URL.test(url);
}

export function loadStunUrl(): string | null {
  try {
    const v = localStorage.getItem(STUN_KEY);
    return v && validStunUrl(v) ? v : null;
  } catch {
    return null;
  }
}

/** Saves a valid STUN address, or removes the setting when `url` is null. Returns false for an invalid address. */
export function saveStunUrl(url: string | null): boolean {
  try {
    if (url === null) localStorage.removeItem(STUN_KEY);
    else if (validStunUrl(url)) localStorage.setItem(STUN_KEY, url);
    else return false;
    return true;
  } catch {
    return false;
  }
}

/* ───────────── messages ───────────── */

type Msg =
  | { t: 'hello'; v: number; nonce: string; vault: boolean }
  | { t: 'proof'; mac: string }
  | { t: 'confirm' }
  | { t: 'file'; size: number; chunks: number; sha256: string }
  | { t: 'end' }
  | { t: 'ack'; ok: boolean; why?: string }
  | { t: 'abort'; why: string };
type MsgType = Msg['t'];

const HEX64 = /^[0-9a-f]{64}$/;

function parseMsg(raw: string): Msg {
  const bad = () => new P2pError('bad-message');
  const m = JSON.parse(raw) as Msg;
  if (!m || typeof m !== 'object') throw bad();
  switch (m.t) {
    case 'hello':
      if (typeof m.v !== 'number' || typeof m.nonce !== 'string' || typeof m.vault !== 'boolean') throw bad();
      return m;
    case 'proof':
      if (typeof m.mac !== 'string') throw bad();
      return m;
    case 'confirm':
    case 'end':
      return m;
    case 'file':
      if (!Number.isSafeInteger(m.size) || m.size < 1 || m.chunks !== Math.ceil(m.size / CHUNK_BYTES) || typeof m.sha256 !== 'string' || !HEX64.test(m.sha256)) throw bad();
      return m;
    case 'ack':
      if (typeof m.ok !== 'boolean' || (m.why !== undefined && typeof m.why !== 'string')) throw bad();
      return m;
    case 'abort':
      if (typeof m.why !== 'string') throw bad();
      return m;
    default:
      throw bad();
  }
}

function b64Bytes(s: string, len: number): Bytes {
  let b: Bytes;
  try {
    b = unb64url(s);
  } catch {
    throw new P2pError('bad-message');
  }
  if (b.byteLength !== len) throw new P2pError('bad-message');
  return b;
}

function parseVault(bytes: Bytes): VaultFile {
  let f: unknown;
  try {
    f = JSON.parse(new TextDecoder().decode(bytes));
    validateFile(f);
  } catch {
    throw new P2pError('bad-file');
  }
  return f as VaultFile;
}

/* ───────────── the link ───────────── */

/** What the protocol waits for: a message, a binary chunk, or the person's answer about the words. */
type Incoming = { msg: Msg } | { bin: Bytes } | { mine: boolean };

/** Queues what arrives. `next` gives the oldest item, or throws the code when nothing comes in time (0 waits forever). */
class Inbox {
  private items: Incoming[] = [];
  private wake: (() => void) | null = null;
  private stopped: P2pError | null = null;

  push(x: Incoming): void {
    if (this.stopped) return;
    this.items.push(x);
    this.poke();
  }

  close(e: P2pError): void {
    this.stopped = e;
    this.items = [];
    this.poke();
  }

  async next(ms: number, code: string): Promise<Incoming> {
    for (;;) {
      if (this.stopped) throw this.stopped;
      const x = this.items.shift();
      if (x) return x;
      const arrived = await new Promise<boolean>((resolve) => {
        const timer = ms > 0 ? setTimeout(() => { this.wake = null; resolve(false); }, ms) : null;
        this.wake = () => {
          if (timer) clearTimeout(timer);
          this.wake = null;
          resolve(true);
        };
      });
      if (!arrived) throw new P2pError(code);
    }
  }

  private poke(): void {
    const w = this.wake;
    this.wake = null;
    w?.();
  }
}

function deferred(): { promise: Promise<void>; resolve: () => void; reject: (e: unknown) => void } {
  let resolve!: () => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<void>((a, b) => {
    resolve = () => a();
    reject = b;
  });
  promise.catch(() => undefined);
  return { promise, resolve, reject };
}

function withTimeout<T>(p: Promise<T>, ms: number, code: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new P2pError(code)), ms);
  });
  return Promise.race([p, late]).finally(() => clearTimeout(timer));
}

const other = (r: P2pRole): P2pRole => (r === 'offer' ? 'answer' : 'offer');

/**
 * One direct sync between two devices. Create it with `DirectLink.offer` (the device that shows the first code) or
 * `DirectLink.answer` (the device that scans it). The protocol then runs by itself and reports through `onChange`.
 * Each side announces its own failure to the other; a peer's abort is shown and not sent back.
 */
export class DirectLink {
  private snap: P2pSnapshot;
  private ch: RTCDataChannel | null = null;
  private readonly inbox = new Inbox();
  private readonly drains = new Set<() => void>();
  private readonly opened = deferred();
  private offerSdp = '';
  private answerSdp = '';
  private peerVault = false;
  private stopErr: P2pError | null = null;
  private ended = false;

  private constructor(
    readonly role: P2pRole,
    private readonly deps: P2pDeps,
    private readonly pc: RTCPeerConnection,
    private readonly t: P2pTimeouts,
    private readonly proof: CryptoKey | null,
  ) {
    this.snap = { role, phase: 'gathering', words: null, sent: 0, total: 0, error: null };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') this.fail(new P2pError('connection-failed'));
    };
  }

  /** The device that shows the first code. Resolves once `sdp` (the offer) is ready to show. */
  static async offer(deps: P2pDeps): Promise<DirectLink> {
    const link = await DirectLink.create('offer', deps);
    try {
      link.attach(link.pc.createDataChannel(LABEL, { ordered: true }));
      await link.pc.setLocalDescription(await link.pc.createOffer());
      link.offerSdp = await link.gather();
    } catch (e) {
      link.teardown();
      throw e instanceof P2pError ? e : new P2pError('connection-failed');
    }
    link.put({ phase: 'offer-ready' });
    void link.run();
    return link;
  }

  /** The device that scanned the offer. Resolves once `sdp` (the answer) is ready to show. */
  static async answer(deps: P2pDeps, offerSdp: string): Promise<DirectLink> {
    checkSdp(offerSdp);
    const link = await DirectLink.create('answer', deps);
    try {
      link.pc.ondatachannel = (ev) => link.attach(ev.channel);
      try {
        await link.pc.setRemoteDescription({ type: 'offer', sdp: offerSdp });
      } catch {
        throw new P2pError('bad-code');
      }
      link.offerSdp = offerSdp;
      await link.pc.setLocalDescription(await link.pc.createAnswer());
      link.answerSdp = await link.gather();
    } catch (e) {
      link.teardown();
      throw e instanceof P2pError ? e : new P2pError('connection-failed');
    }
    link.put({ phase: 'answer-ready' });
    void link.run();
    return link;
  }

  private static async create(role: P2pRole, deps: P2pDeps): Promise<DirectLink> {
    let proof: CryptoKey | null = null;
    if (deps.localFile()) {
      // A device with a vault must hold its key to prove it. A locked one cannot sync directly.
      const key = deps.vaultKey();
      if (!key) throw new P2pError('needs-unlock');
      try {
        proof = await proofKey(key);
      } finally {
        wipe(key);
      }
    }
    const Rtc = deps.rtc ?? (globalThis as { RTCPeerConnection?: RtcCtor }).RTCPeerConnection;
    if (!Rtc) throw new P2pError('no-webrtc');
    // No servers at all, unless the person named a STUN address.
    const pc = new Rtc({ iceServers: deps.stun ? [{ urls: deps.stun }] : [] });
    return new DirectLink(role, deps, pc, { ...DEFAULT_TIMEOUTS, ...deps.timeouts }, proof);
  }

  /** The connection description to show as codes: the offer, or the answer. */
  get sdp(): string {
    return this.role === 'offer' ? this.offerSdp : this.answerSdp;
  }

  /** Offer side: the other device's answer has been read. The connection starts from here. */
  async acceptAnswer(answerSdp: string): Promise<void> {
    if (this.role !== 'offer' || this.answerSdp || this.ended) throw new P2pError('bad-state');
    checkSdp(answerSdp);
    try {
      await this.pc.setRemoteDescription({ type: 'answer', sdp: answerSdp });
    } catch {
      throw new P2pError('bad-code');
    }
    this.answerSdp = answerSdp;
    this.put({ phase: 'connecting' });
  }

  /** The person's decision about the six words: they match, or not. */
  confirmWords(match: boolean): void {
    if (!this.ended) this.inbox.push({ mine: match });
  }

  /** Stops at once on this device; the other device is told. */
  cancel(): void {
    this.fail(new P2pError('cancelled'));
  }

  private async gather(): Promise<string> {
    const pc = this.pc;
    if (pc.iceGatheringState !== 'complete') {
      await new Promise<void>((resolve) => {
        const done = () => {
          clearTimeout(timer);
          pc.removeEventListener('icegatheringstatechange', check);
          resolve();
        };
        const check = () => {
          if (pc.iceGatheringState === 'complete') done();
        };
        const timer = setTimeout(done, this.t.ice);
        pc.addEventListener('icegatheringstatechange', check);
      });
    }
    const sdp = pc.localDescription?.sdp ?? '';
    if (!/^a=candidate:/m.test(sdp)) throw new P2pError('no-network');
    return sdp;
  }

  private attach(dc: RTCDataChannel): void {
    this.ch = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = BUFFER_LOW;
    dc.addEventListener('bufferedamountlow', () => this.wakeDrains());
    dc.addEventListener('message', (ev) => this.onData(ev.data));
    dc.addEventListener('close', () => this.fail(new P2pError('closed'), false));
    dc.addEventListener('error', () => this.fail(new P2pError('closed'), false));
    if (dc.readyState === 'open') this.opened.resolve();
    else dc.addEventListener('open', () => this.opened.resolve());
  }

  private onData(data: unknown): void {
    if (typeof data === 'string') {
      let m: Msg;
      try {
        m = parseMsg(data);
      } catch {
        this.fail(new P2pError('bad-message'));
        return;
      }
      if (m.t === 'abort') {
        this.fail(new P2pError(m.why === 'declined' ? 'peer-declined' : m.why.slice(0, 40)), false);
        return;
      }
      this.inbox.push({ msg: m });
      return;
    }
    if (data && typeof (data as ArrayBuffer).byteLength === 'number') {
      this.inbox.push({ bin: new Uint8Array(data as ArrayBuffer) });
      return;
    }
    this.fail(new P2pError('bad-message'));
  }

  private put(p: Partial<P2pSnapshot>): void {
    if (this.ended) return;
    this.snap = { ...this.snap, ...p };
    this.deps.onChange?.(this.snap);
  }

  private fail(e: P2pError, notify = true): void {
    if (this.ended) return;
    if (notify) this.sendAbort(e.code);
    this.stopErr = e;
    this.opened.reject(e);
    this.inbox.close(e);
    this.wakeDrains();
    if (e.code === 'cancelled') this.finish('cancelled', null);
    else this.finish('failed', e.code);
  }

  private finish(phase: 'done' | 'failed' | 'cancelled', error: string | null): void {
    if (this.ended) return;
    this.ended = true;
    this.snap = { ...this.snap, phase, error };
    this.deps.onChange?.(this.snap);
    setTimeout(() => this.teardown(), this.t.grace);
  }

  private teardown(): void {
    try { this.ch?.close(); } catch { /* already closed */ }
    try { this.pc.close(); } catch { /* already closed */ }
  }

  private sendAbort(code: string): void {
    try {
      if (this.ch?.readyState === 'open') this.ch.send(JSON.stringify({ t: 'abort', why: code }));
    } catch { /* the channel is gone */ }
  }

  private live(): void {
    if (this.stopErr) throw this.stopErr;
    if (this.ended) throw new P2pError('closed');
  }

  private raw(data: string | Bytes): void {
    this.live();
    const ch = this.ch;
    if (!ch || ch.readyState !== 'open') throw new P2pError('closed');
    if (typeof data === 'string') ch.send(data);
    else ch.send(data);
  }

  private send(m: Msg): void {
    this.raw(JSON.stringify(m));
  }

  /** Waits while too much is queued. The channel's low-water event (or a stop) wakes it. */
  private async room(): Promise<void> {
    this.live();
    while ((this.ch?.bufferedAmount ?? 0) > BUFFER_HIGH) {
      await new Promise<void>((resolve, reject) => {
        const wake = () => {
          clearTimeout(timer);
          this.drains.delete(wake);
          resolve();
        };
        const timer = setTimeout(() => {
          this.drains.delete(wake);
          reject(new P2pError('stalled'));
        }, this.t.idle);
        this.drains.add(wake);
      });
      this.live();
    }
  }

  private wakeDrains(): void {
    const all = [...this.drains];
    this.drains.clear();
    for (const w of all) w();
  }

  private async expect<T extends MsgType>(type: T, ms: number): Promise<Extract<Msg, { t: T }>> {
    const x = await this.inbox.next(ms, 'timeout');
    if (!('msg' in x) || x.msg.t !== type) throw new P2pError('bad-message');
    return x.msg as Extract<Msg, { t: T }>;
  }

  private async run(): Promise<void> {
    try {
      await this.handshake();
      await this.transfer();
      this.finish('done', null);
    } catch (e) {
      this.fail(e instanceof P2pError ? e : new P2pError('failed'));
    }
  }

  private async handshake(): Promise<void> {
    await this.opened.promise;
    this.put({ phase: 'verifying' });
    const mine = randomBytes(32);
    this.send({ t: 'hello', v: 1, nonce: b64url(mine), vault: this.proof !== null });
    const hello = await this.expect('hello', this.t.hello);
    if (hello.v !== 1) throw new P2pError('version');
    const theirs = b64Bytes(hello.nonce, 32);
    this.peerVault = hello.vault;
    if (!this.proof && !this.peerVault) throw new P2pError('no-vault');
    const asOffer = this.role === 'offer';
    const tx = transcript({
      offerSdp: this.offerSdp,
      answerSdp: this.answerSdp,
      offerNonce: asOffer ? mine : theirs,
      answerNonce: asOffer ? theirs : mine,
    });
    // Only two devices that both hold the vault can prove it. Otherwise the proof is skipped and the words decide.
    if (this.proof && this.peerVault) {
      this.send({ t: 'proof', mac: b64url(await proofMac(this.proof, this.role, tx)) });
      const p = await this.expect('proof', this.t.hello);
      if (!(await proofCheck(this.proof, other(this.role), tx, b64Bytes(p.mac, 32)))) throw new P2pError('proof-failed');
    }
    this.put({ phase: 'words', words: await sixWords(tx) });
    await this.confirm();
  }

  /** Both people must say the words match: mine from the screen, the other device's over the channel. */
  private async confirm(): Promise<void> {
    let mine = false;
    let theirs = false;
    while (!mine || !theirs) {
      const x = await this.inbox.next(this.t.confirm, 'timeout');
      if ('mine' in x) {
        if (!x.mine) throw new P2pError('declined');
        mine = true;
        this.send({ t: 'confirm' });
      } else if ('msg' in x && x.msg.t === 'confirm') {
        theirs = true;
      } else {
        throw new P2pError('bad-message');
      }
    }
  }

  private async transfer(): Promise<void> {
    const offerVault = this.role === 'offer' ? this.proof !== null : this.peerVault;
    if ((offerVault ? 'offer' : 'answer') === this.role) {
      // First leg: this device sends its file, the other merges it and acknowledges.
      await this.sendFile();
      const a = await this.expect('ack', this.t.ack);
      if (!a.ok) throw new P2pError(a.why ?? 'refused');
      if (this.peerVault) {
        // Second leg: the other device had a vault, so it sends its merged copy back and this device merges it too.
        const back = await this.receiveFile();
        if (!(await this.absorb(back))) {
          this.send({ t: 'ack', ok: false, why: 'refused' });
          throw new P2pError('refused');
        }
        this.send({ t: 'ack', ok: true });
      }
      return;
    }
    // First leg, received: merge the other device's file (or adopt it when this device has no vault yet).
    const remote = await this.receiveFile();
    const ok = await this.absorb(remote);
    this.send(ok ? { t: 'ack', ok: true } : { t: 'ack', ok: false, why: 'refused' });
    if (!ok) throw new P2pError('refused');
    if (this.proof) {
      await this.sendFile();
      const a = await this.expect('ack', this.t.ack);
      if (!a.ok) throw new P2pError(a.why ?? 'refused');
    }
  }

  private async absorb(remote: VaultFile): Promise<boolean> {
    this.put({ phase: 'merging' });
    try {
      return await this.deps.merge(remote);
    } catch {
      throw new P2pError('merge-failed');
    }
  }

  /** Sends the sealed vault file: a header with size and SHA-256, the chunks (paused by the send buffer), then the end. */
  private async sendFile(): Promise<void> {
    const file = this.deps.localFile();
    if (!file) throw new P2pError('no-vault');
    const bytes = utf8(JSON.stringify(file));
    const size = bytes.byteLength;
    this.send({ t: 'file', size, chunks: Math.ceil(size / CHUNK_BYTES), sha256: await sha256Hex(bytes) });
    this.put({ phase: 'sending', sent: 0, total: size });
    let n = 0;
    for (let o = 0; o < size; o += CHUNK_BYTES) {
      await this.room();
      const end = Math.min(size, o + CHUNK_BYTES);
      this.raw(bytes.subarray(o, end));
      n++;
      if (n % PROGRESS_EVERY === 0 || end === size) this.put({ sent: end });
    }
    this.send({ t: 'end' });
  }

  private async receiveFile(): Promise<VaultFile> {
    const head = await this.expect('file', this.t.ack);
    const rx = new Reassembly({ size: head.size, chunks: head.chunks, sha256: head.sha256 });
    this.put({ phase: 'receiving', sent: 0, total: head.size });
    let n = 0;
    for (;;) {
      const x = await this.inbox.next(this.t.idle, 'stalled');
      if ('bin' in x) {
        rx.add(x.bin);
        n++;
        if (n % PROGRESS_EVERY === 0) this.put({ sent: rx.received });
        continue;
      }
      if ('msg' in x && x.msg.t === 'end') break;
      throw new P2pError('bad-message');
    }
    const bytes = await withTimeout(rx.finish(), this.t.hash, 'timeout');
    this.put({ sent: head.size });
    return parseVault(bytes);
  }
}
