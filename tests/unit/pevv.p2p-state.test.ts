/**
 * Direct device sync, the state machine: two DirectLink objects talk over a mocked RTCPeerConnection pair (the SDP text
 * links the two sides, the data channel delivers after a delay). Covers the handshake, the proof, the six words, the
 * transfer and its failures, and the real store on both ends. The pure parts are in pevv.p2p.test.ts.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ARGON2_MIN } from '@/pevv/crypto';
import { emptyEntry, type VaultFile } from '@/pevv/model';
import { mergeVaults } from '@/pevv/merge';
import * as S from '@/pevv/store';
import * as V from '@/pevv/vault';
import {
  BUFFER_HIGH, CHUNK_BYTES, BUFFER_LOW, DirectLink, SdpCollector, sdpFrames,
  type P2pDeps, type P2pSnapshot, type P2pTimeouts, type RtcCtor,
} from '@/pevv/host/webrtc';

const TERMINAL = new Set(['done', 'failed', 'cancelled']);
const TIMEOUTS: Partial<P2pTimeouts> = { hello: 500, idle: 500, hash: 500, ack: 500, confirm: 500, ice: 200, grace: 30 };
const STORE_TIMEOUTS: Partial<P2pTimeouts> = { hello: 5000, idle: 5000, hash: 5000, ack: 5000, confirm: 5000, ice: 200, grace: 30 };

const fastKdf = async () => ({ alg: 'argon2id' as const, ...ARGON2_MIN, salt: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))) });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const copy = (f: VaultFile): VaultFile => JSON.parse(JSON.stringify(f)) as VaultFile;
const padded = (f: VaultFile, n: number): VaultFile => Object.assign(copy(f), { padding: 'x'.repeat(n) });

/* ───────────── the mocked RTCPeerConnection pair ───────────── */

type Side = 'offer' | 'answer';
interface Net {
  /** Milliseconds before a message is delivered. */
  delay: number;
  /** Lets a test change or drop what the offering side sends. Return the data to deliver, or null to drop it. */
  fromOffer?: (data: string | Uint8Array) => string | Uint8Array | null;
}

class FakeChannel extends EventTarget {
  readyState: 'connecting' | 'open' | 'closed' = 'connecting';
  binaryType: BinaryType = 'blob';
  bufferedAmount = 0;
  bufferedAmountLowThreshold = 0;
  maxBuffered = 0;
  peer: FakeChannel | null = null;
  readonly sent: Array<string | Uint8Array> = [];

  constructor(readonly side: Side, private readonly net: Net) {
    super();
  }

  send(data: string | Uint8Array): void {
    const peer = this.peer;
    if (this.readyState !== 'open' || !peer) throw new Error('InvalidStateError');
    const copied = typeof data === 'string' ? data : new Uint8Array(data);
    this.sent.push(copied);
    const size = typeof copied === 'string' ? new TextEncoder().encode(copied).byteLength : copied.byteLength;
    this.bufferedAmount += size;
    this.maxBuffered = Math.max(this.maxBuffered, this.bufferedAmount);
    setTimeout(() => {
      this.bufferedAmount -= size;
      if (this.bufferedAmount <= this.bufferedAmountLowThreshold) this.dispatchEvent(new Event('bufferedamountlow'));
      if (peer.readyState !== 'open') return;
      const out = this.side === 'offer' && this.net.fromOffer ? this.net.fromOffer(copied) : copied;
      if (out === null) return;
      const deliver = typeof out === 'string' ? out : out.slice();
      peer.dispatchEvent(new MessageEvent('message', { data: typeof deliver === 'string' ? deliver : deliver.buffer }));
    }, this.net.delay);
  }

  close(): void {
    if (this.readyState === 'closed') return;
    this.readyState = 'closed';
    const peer = this.peer;
    if (peer && peer.readyState !== 'closed') {
      setTimeout(() => {
        peer.readyState = 'closed';
        peer.dispatchEvent(new Event('close'));
      }, 0);
    }
  }
}

/** Connects the two data channels once both sides hold each other's description. */
function connectChannels(offerer: FakePc, answerer: FakePc, net: Net): void {
  const ch = offerer.channels[0];
  if (!ch) throw new Error('no data channel was created');
  const twin = new FakeChannel('answer', net);
  answerer.channels.push(twin);
  ch.peer = twin;
  twin.peer = ch;
  answerer.ondatachannel?.({ channel: twin as unknown as RTCDataChannel });
  setTimeout(() => {
    ch.readyState = 'open';
    twin.readyState = 'open';
    ch.dispatchEvent(new Event('open'));
    twin.dispatchEvent(new Event('open'));
  }, 0);
}

class FakePc extends EventTarget {
  iceGatheringState: RTCIceGatheringState = 'new';
  connectionState: RTCPeerConnectionState = 'new';
  localDescription: { type: string; sdp: string } | null = null;
  remoteDescription: { type: string; sdp: string } | null = null;
  ondatachannel: ((ev: { channel: RTCDataChannel }) => void) | null = null;
  onconnectionstatechange: (() => void) | null = null;
  readonly channels: FakeChannel[] = [];
  private readonly id: number;
  private readonly fp: string;

  constructor(readonly config: RTCConfiguration, private readonly net: Net, readonly all: FakePc[]) {
    super();
    all.push(this);
    this.id = all.length;
    this.fp = Array.from({ length: 32 }, (_, i) => ((this.id * 13 + i * 7) & 0xff).toString(16).padStart(2, '0').toUpperCase()).join(':');
  }

  createDataChannel(_label: string, _opts?: RTCDataChannelInit): RTCDataChannel {
    const ch = new FakeChannel('offer', this.net);
    this.channels.push(ch);
    return ch as unknown as RTCDataChannel;
  }

  async createOffer(): Promise<RTCSessionDescriptionInit> {
    return { type: 'offer', sdp: this.describe('offer') };
  }

  async createAnswer(): Promise<RTCSessionDescriptionInit> {
    return { type: 'answer', sdp: this.describe('answer') };
  }

  async setLocalDescription(d: RTCSessionDescriptionInit): Promise<void> {
    this.localDescription = { type: d.type ?? '', sdp: d.sdp ?? '' };
    this.iceGatheringState = 'gathering';
    setTimeout(() => {
      this.iceGatheringState = 'complete';
      this.dispatchEvent(new Event('icegatheringstatechange'));
    }, 0);
  }

  async setRemoteDescription(d: RTCSessionDescriptionInit): Promise<void> {
    const sdp = d.sdp ?? '';
    const other = this.all.find((p) => p !== this && p.localDescription?.sdp === sdp);
    if (!other) throw new Error('no peer holds this description');
    this.remoteDescription = { type: d.type ?? '', sdp };
    // The offering side receives the answer last: both descriptions are known now, so the channel can open.
    if (d.type === 'answer') connectChannels(this, other, this.net);
  }

  close(): void {
    this.connectionState = 'closed';
    for (const c of this.channels) c.close();
  }

  failConnection(): void {
    this.connectionState = 'failed';
    this.onconnectionstatechange?.();
  }

  /** A session description in the shape a browser makes for a data channel: fingerprint, a host candidate, the end marker. */
  private describe(kind: Side): string {
    return [
      'v=0', `o=- ${this.id} 2 IN IP4 127.0.0.1`, 's=-', 't=0 0', 'a=group:BUNDLE 0', 'a=msid-semantic: WMS',
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0', `a=ice-ufrag:u${this.id}`, `a=ice-pwd:${'p'.repeat(24)}`,
      `a=fingerprint:sha-256 ${this.fp}`, `a=setup:${kind === 'offer' ? 'actpass' : 'active'}`, 'a=sctp-port:5000',
      `a=candidate:${this.id} 1 udp 2122260223 192.168.1.${this.id + 10} 50000 typ host`, 'a=end-of-candidates', '',
    ].join('\r\n');
  }
}

/** A constructor the link can use in place of RTCPeerConnection; every instance joins `all`, in creation order. */
function fakeRtc(net: Net, all: FakePc[]): RtcCtor {
  return function FakeRtc(config: RTCConfiguration) {
    return new FakePc(config, net, all);
  } as unknown as RtcCtor;
}

/* ───────────── devices ───────────── */

/** Records what a link reports, and lets a test wait for a phase. */
class Tracker {
  readonly seen: P2pSnapshot[] = [];
  private waiters: Array<{ match: (s: P2pSnapshot) => boolean; fn: (s: P2pSnapshot) => void }> = [];

  readonly onChange = (s: P2pSnapshot): void => {
    this.seen.push(s);
    for (const w of [...this.waiters]) {
      if (w.match(s)) {
        this.waiters = this.waiters.filter((x) => x !== w);
        w.fn(s);
      }
    }
  };

  waitFor(match: (s: P2pSnapshot) => boolean): Promise<P2pSnapshot> {
    const hit = this.seen.find(match);
    if (hit) return Promise.resolve(hit);
    return new Promise((resolve) => this.waiters.push({ match, fn: resolve }));
  }

  end(): Promise<P2pSnapshot> {
    return this.waitFor((s) => TERMINAL.has(s.phase));
  }

  get last(): P2pSnapshot | undefined {
    return this.seen[this.seen.length - 1];
  }

  words(): string[] | null | undefined {
    return this.seen.find((s) => s.phase === 'words')?.words;
  }
}

/** A device in the protocol tests: a file and key (or none), and a merge that either takes the remote copy or marks it. */
class Device extends Tracker {
  readonly received: VaultFile[] = [];
  refuse = false;

  constructor(public file: VaultFile | null, private readonly key: Uint8Array | null, private readonly takeWhole: boolean) {
    super();
  }

  deps(rtc: RtcCtor, timeouts: Partial<P2pTimeouts> = TIMEOUTS): P2pDeps {
    return {
      localFile: () => this.file,
      vaultKey: () => (this.key ? new Uint8Array(this.key) : null),
      merge: async (remote) => {
        this.received.push(remote);
        if (this.refuse) return false;
        this.file = this.takeWhole ? remote : { ...remote, updated: remote.updated + 1 };
        return true;
      },
      onChange: this.onChange,
      rtc,
      timeouts,
    };
  }
}

interface Pair {
  offer: DirectLink;
  answer: DirectLink;
  all: FakePc[];
  offerCh: FakeChannel;
  answerCh: FakeChannel;
}

/** Runs the whole pairing the way people do it: the offer as codes, the answer read back, then the answer as codes. */
async function pairDeps(offerDeps: P2pDeps, answerDeps: P2pDeps, all: FakePc[]): Promise<Pair> {
  const readCode = async (text: string): Promise<string> => {
    const r = await new SdpCollector().feed(text);
    if (!r?.sdp) throw new Error('the code was incomplete');
    return r.sdp;
  };
  const offer = await DirectLink.offer(offerDeps);
  const answer = await DirectLink.answer(answerDeps, await readCode((await sdpFrames(offer.sdp)).join('\n')));
  await offer.acceptAnswer(await readCode((await sdpFrames(answer.sdp)).join('\n')));
  return { offer, answer, all, offerCh: all[0]!.channels[0]!, answerCh: all[1]!.channels[0]! };
}

/** A person who has compared the six words and says they match. */
function confirmWhenWords(t: Tracker, link: DirectLink, match = true): void {
  void t.waitFor((s) => s.phase === 'words').then(() => link.confirmWords(match));
}

interface PairOpts {
  net?: Net;
  /** Both people confirm the words as soon as they are shown (the default). */
  confirm?: boolean;
  /** Timeouts for each side. Left out, both use TIMEOUTS. */
  timeouts?: { a?: Partial<P2pTimeouts>; b?: Partial<P2pTimeouts> };
}

async function pair(a: Device, b: Device, opts: PairOpts = {}): Promise<Pair> {
  const all: FakePc[] = [];
  const rtc = fakeRtc(opts.net ?? { delay: 1 }, all);
  const p = await pairDeps(a.deps(rtc, opts.timeouts?.a), b.deps(rtc, opts.timeouts?.b), all);
  if (opts.confirm !== false) {
    confirmWhenWords(a, p.offer);
    confirmWhenWords(b, p.answer);
  }
  return p;
}

const sentTypes = (ch: FakeChannel): string[] =>
  ch.sent.filter((x): x is string => typeof x === 'string').map((x) => (JSON.parse(x) as { t: string }).t);

/* ───────────── the vaults ───────────── */

let base: VaultFile;
let key: Uint8Array;

beforeAll(async () => {
  const { file, session } = await V.createVault('pw', await fastKdf());
  const meta = await V.readMeta(file, session);
  // An item with a plain title and password: only its ciphertext may ever be on the wire.
  base = (await V.putEntry(file, session, meta, null, { ...emptyEntry('login'), title: 'secret-title-xyz', password: 'hunter2-plain' })).file;
  key = new Uint8Array(session.raw);
  V.endSession(session);
});

describe('direct sync protocol over a mocked RTCPeerConnection pair', () => {
  it('a vault device sends its sealed file to an empty one after the same six words, and the empty one adopts it', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b);
    const [ea, eb] = await Promise.all([a.end(), b.end()]);
    expect(ea.phase).toBe('done');
    expect(eb.phase).toBe('done');
    expect(b.received).toEqual([base]);
    expect(b.file).toEqual(base);
    expect(a.words()).toEqual(b.words());
    expect(a.words()).toHaveLength(6);
    // An empty device has no key to prove with, so no proof is sent by either side.
    expect(sentTypes(p.offerCh)).not.toContain('proof');
    expect(sentTypes(p.answerCh)).not.toContain('proof');
  });

  it('two vault devices prove the key to each other, the offer sends, the answer merges and sends its copy back, and both end with the same file', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(copy(base), key, false);
    const p = await pair(a, b);
    const [ea, eb] = await Promise.all([a.end(), b.end()]);
    expect([ea.phase, eb.phase]).toEqual(['done', 'done']);
    expect(sentTypes(p.offerCh)).toContain('proof');
    expect(sentTypes(p.answerCh)).toContain('proof');
    expect(b.received).toEqual([base]);
    // The offer took the copy the answer sent back, so both devices hold the same bytes.
    expect(a.received).toHaveLength(1);
    expect(a.file).toEqual(b.file);
    expect(a.file!.updated).toBe(base.updated + 1);
    expect(a.words()).toEqual(b.words());
  });

  it('an empty device that makes the offer still receives the vault from the device that answers', async () => {
    const a = new Device(null, null, true);
    const b = new Device(copy(base), key, true);
    await pair(a, b);
    await Promise.all([a.end(), b.end()]);
    expect(a.received).toEqual([base]);
    expect(a.file).toEqual(base);
    expect(b.last?.phase).toBe('done');
  });

  it('a different vault fails the proof on both sides, and no file moves', async () => {
    const other = await V.createVault('pw', await fastKdf());
    const otherKey = new Uint8Array(other.session.raw);
    const a = new Device(copy(base), key, true);
    const b = new Device(other.file, otherKey, true);
    const p = await pair(a, b);
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'proof-failed' });
    expect(await b.end()).toMatchObject({ phase: 'failed', error: 'proof-failed' });
    expect(a.received).toEqual([]);
    expect(b.received).toEqual([]);
    expect(sentTypes(p.offerCh)).not.toContain('file');
    expect(sentTypes(p.answerCh)).not.toContain('file');
  });

  it('the six words are required: a declined step sends nothing, and the other side is told', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b, { confirm: false });
    await b.waitFor((s) => s.phase === 'words');
    p.answer.confirmWords(false);
    expect(await b.end()).toMatchObject({ phase: 'failed', error: 'declined' });
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'peer-declined' });
    expect(sentTypes(p.offerCh)).not.toContain('file');
    expect(b.received).toEqual([]);
  });

  it('the transfer waits until both people have confirmed the words', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b, { confirm: false });
    await a.waitFor((s) => s.phase === 'words');
    await b.waitFor((s) => s.phase === 'words');
    p.offer.confirmWords(true);
    await sleep(30);
    expect(a.last?.phase).toBe('words');
    expect(sentTypes(p.offerCh)).not.toContain('file');
    p.answer.confirmWords(true);
    await Promise.all([a.end(), b.end()]);
    expect(b.received).toEqual([base]);
  });

  it('a cancel during the transfer stops both devices, and nothing is merged', async () => {
    const a = new Device(padded(base, 2_000_000), key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b, { net: { delay: 2 } });
    await a.waitFor((s) => s.phase === 'sending');
    p.offer.cancel();
    expect((await a.end()).phase).toBe('cancelled');
    expect((await b.end()).phase).toBe('cancelled');
    expect(b.received).toEqual([]);
  });

  it('a file that changes on the way is refused by its SHA-256, and nothing is merged', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    let binaries = 0;
    const net: Net = {
      delay: 1,
      fromOffer: (d) => {
        if (!(d instanceof Uint8Array)) return d;
        binaries++;
        if (binaries !== 1) return d;
        const changed = d.slice();
        changed[10] = (changed[10]! ^ 0x40) & 0xff;
        return changed;
      },
    };
    await pair(a, b, { net });
    expect(await b.end()).toMatchObject({ phase: 'failed', error: 'hash-mismatch' });
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'hash-mismatch' });
    expect(b.received).toEqual([]);
  });

  it('a transfer that stops moving times out on the receiving side', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    const net: Net = {
      delay: 1,
      fromOffer: (d) => (typeof d === 'string' && (JSON.parse(d) as { t: string }).t !== 'end' ? d : null),
    };
    // In production the receiver's idle wait (30 s) ends well before the sender's ack wait (120 s). Keep that order here.
    await pair(a, b, { net, timeouts: { a: { ack: 2000 } } });
    expect(await b.end()).toMatchObject({ phase: 'failed', error: 'stalled' });
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'stalled' });
    expect(b.received).toEqual([]);
  });

  it('the send buffer pauses the sender: the queue reaches the high-water mark and never passes it by more than a chunk', async () => {
    const big = padded(base, 2_000_000);
    expect(JSON.stringify(big).length).toBeGreaterThan(BUFFER_HIGH);
    const a = new Device(big, key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b, { net: { delay: 2 } });
    expect((await a.end()).phase).toBe('done');
    expect((await b.end()).phase).toBe('done');
    expect(b.received).toEqual([big]);
    expect(p.offerCh.maxBuffered).toBeGreaterThan(BUFFER_HIGH);
    expect(p.offerCh.maxBuffered).toBeLessThanOrEqual(BUFFER_HIGH + CHUNK_BYTES);
    expect(BUFFER_LOW).toBeLessThan(BUFFER_HIGH);
  });

  it('the wire carries the encrypted vault file only: its exact JSON, and no plaintext title or password', async () => {
    const a = new Device(copy(base), key, true);
    const b = new Device(null, null, true);
    const p = await pair(a, b);
    await Promise.all([a.end(), b.end()]);
    const chunks = p.offerCh.sent.filter((x): x is Uint8Array => x instanceof Uint8Array);
    const wire = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
    let o = 0;
    for (const c of chunks) {
      wire.set(c, o);
      o += c.byteLength;
    }
    const text = new TextDecoder().decode(wire);
    expect(text).toBe(JSON.stringify(base));
    expect(text).not.toContain('secret-title-xyz');
    expect(text).not.toContain('hunter2-plain');
  });

  it('neither device has a vault: the sync stops with no-vault', async () => {
    const a = new Device(null, null, true);
    const b = new Device(null, null, true);
    await pair(a, b);
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'no-vault' });
    expect(await b.end()).toMatchObject({ phase: 'failed', error: 'no-vault' });
  });

  it('a device whose vault is locked is refused before any connection is made', async () => {
    const all: FakePc[] = [];
    const locked = new Device(copy(base), null, true);
    await expect(DirectLink.offer(locked.deps(fakeRtc({ delay: 0 }, all)))).rejects.toMatchObject({ code: 'needs-unlock' });
    expect(all).toHaveLength(0);
  });

  it('an answer code that is not a session description is refused', async () => {
    const b = new Device(null, null, true);
    await expect(DirectLink.answer(b.deps(fakeRtc({ delay: 0 }, [])), 'v=0 not a description')).rejects.toMatchObject({ code: 'bad-code' });
  });

  it('a cancelled offer that nobody answered ends at once', async () => {
    const a = new Device(null, null, true);
    const offer = await DirectLink.offer(a.deps(fakeRtc({ delay: 0 }, [])));
    offer.cancel();
    expect((await a.end()).phase).toBe('cancelled');
  });

  it('a connection that fails is reported, not left waiting', async () => {
    const all: FakePc[] = [];
    const a = new Device(null, null, true);
    await DirectLink.offer(a.deps(fakeRtc({ delay: 0 }, all)));
    all[0]!.failConnection();
    expect(await a.end()).toMatchObject({ phase: 'failed', error: 'connection-failed' });
  });
});

/* ───────────── the real store on either end ───────────── */

/** Another device with the same vault: it opened the copy with the master password and made its own edit. */
async function farCopy(from: VaultFile, title: string): Promise<{ file: VaultFile; session: V.Session }> {
  const session = await V.unlockWithPassword(from, 'pw');
  const meta = await V.readMeta(from, session);
  const file = (await V.putEntry(from, session, meta, null, { ...emptyEntry('login'), title })).file;
  return { file, session };
}

describe('direct sync with the real store', () => {
  const titles = () => S.usePevv.getState().entries.map((e) => e.title).sort();

  beforeEach(async () => {
    localStorage.clear();
    S.__setKdfFactory(fastKdf);
    S.destroyVault();
    await S.createVault('pw');
    await S.saveEntry(null, { title: 'alpha', type: 'login' });
  });
  afterEach(() => { S.destroyVault(); });

  /** This device as the store sees it: its file, its key while unlocked, and reconcileRemote (or adopt when it has no vault). */
  function storeDeps(tracker: Tracker, rtc: RtcCtor): P2pDeps {
    return {
      localFile: () => S.usePevv.getState().file,
      vaultKey: () => S.unlockedVaultKey(),
      merge: (remote) => (S.usePevv.getState().file ? S.reconcileRemote(remote, 'peer') : S.adoptRemote(remote)),
      onChange: tracker.onChange,
      rtc,
      timeouts: STORE_TIMEOUTS,
    };
  }

  it('both copies end merged: the store merges the other device\'s edit, and the other device takes the merged copy back', async () => {
    const storeBase = S.usePevv.getState().file!;
    const far = await farCopy(storeBase, 'from-phone');
    // This device edits too, after the other copy was made, so both sides have something to merge.
    await S.saveEntry(null, { title: 'beta', type: 'login' });
    const all: FakePc[] = [];
    const rtc = fakeRtc({ delay: 1 }, all);
    const farTracker = new Tracker();
    const farDeps: P2pDeps = {
      localFile: () => far.file,
      vaultKey: () => new Uint8Array(far.session.raw),
      merge: async (remote) => {
        const out = await mergeVaults(far.session, null, far.file, remote, { writer: 'far-device' });
        if (out.file) far.file = out.file;
        return out.kind !== 'rejected';
      },
      onChange: farTracker.onChange,
      rtc,
      timeouts: STORE_TIMEOUTS,
    };
    const storeTracker = new Tracker();
    const p = await pairDeps(farDeps, storeDeps(storeTracker, rtc), all);
    confirmWhenWords(farTracker, p.offer);
    confirmWhenWords(storeTracker, p.answer);
    expect((await farTracker.end()).phase).toBe('done');
    expect((await storeTracker.end()).phase).toBe('done');
    expect(titles()).toEqual(['alpha', 'beta', 'from-phone']);
    expect(JSON.stringify(S.usePevv.getState().file)).toBe(JSON.stringify(far.file));
    V.endSession(far.session);
  });

  it('an empty device receives the vault, stays locked until the master password unlocks it, and then has every item', async () => {
    const storeBase = S.usePevv.getState().file!;
    const far = await farCopy(storeBase, 'from-phone');
    S.destroyVault();
    expect(S.usePevv.getState().file).toBeNull();
    const all: FakePc[] = [];
    const rtc = fakeRtc({ delay: 1 }, all);
    const farTracker = new Tracker();
    const storeTracker = new Tracker();
    const farDeps: P2pDeps = {
      localFile: () => far.file,
      vaultKey: () => new Uint8Array(far.session.raw),
      merge: async () => true,
      onChange: farTracker.onChange,
      rtc,
      timeouts: STORE_TIMEOUTS,
    };
    const p = await pairDeps(farDeps, storeDeps(storeTracker, rtc), all);
    confirmWhenWords(farTracker, p.offer);
    confirmWhenWords(storeTracker, p.answer);
    expect((await storeTracker.end()).phase).toBe('done');
    expect((await farTracker.end()).phase).toBe('done');
    expect(S.usePevv.getState().status).toBe('locked');
    expect(JSON.stringify(S.usePevv.getState().file)).toBe(JSON.stringify(far.file));
    await S.unlockPassword('pw');
    expect(S.usePevv.getState().status).toBe('unlocked');
    expect(titles()).toEqual(['alpha', 'from-phone']);
    V.endSession(far.session);
  });
});
