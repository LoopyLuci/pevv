/**
 * Direct sync vectors for the Android client (tests/shared/p2p.json). Every value comes from the TypeScript code: the SDP
 * codes (src/pevv/qr.ts packText), the fingerprints, transcript, HMAC proof and six words, the chunk sizes, and the wire
 * messages, which are captured from a real DirectLink (src/pevv/host/webrtc.ts) talking to a scripted peer.
 *
 * The Kotlin test android/app/src/test/java/dev/pevv/app/P2pVectorsTest.kt reproduces them. The SDP codes are compared
 * decoded, not byte for byte: each runtime's gzip writes its own bytes, and both sides check the frames they receive.
 * Everything else is compared exactly. Refresh the file on purpose:
 *   PEVV_WRITE_P2P=1 npx vitest run tests/unit/pevv.p2p-vectors.test.ts
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { VaultFile } from '@/pevv/model';
import { type Bytes, b64url, utf8 } from '@/pevv/bytes';
import { unpackText } from '@/pevv/qr';
import { EFF_SHORT } from '@/pevv/words';
import {
  DirectLink, chunkBytes, fingerprintsOf, proofMac, sdpFrames, sha256Hex, sixWords, transcript,
  type P2pDeps, type P2pSnapshot, type P2pTimeouts, type RtcCtor,
} from '@/pevv/host/webrtc';

const OUT = join(process.cwd(), 'tests', 'shared', 'p2p.json');
const WRITE = process.env.PEVV_WRITE_P2P === '1';

/** A session description in the shape a browser makes for a data channel, with a fingerprint derived from `seed`. */
function sdpText(seed: string, role: 'offer' | 'answer'): string {
  const fp = Array.from({ length: 32 }, (_, i) => ((seed.charCodeAt(i % seed.length) + i * 7) & 0xff).toString(16).padStart(2, '0').toUpperCase()).join(':');
  return [
    'v=0', `o=- ${seed.length} 2 IN IP4 127.0.0.1`, 's=-', 't=0 0', 'a=group:BUNDLE 0', 'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0', 'a=ice-ufrag:abcd', `a=ice-pwd:${'p'.repeat(24)}`,
    `a=fingerprint:sha-256 ${fp}`, `a=setup:${role === 'offer' ? 'actpass' : 'active'}`, 'a=sctp-port:5000', 'a=max-message-size:262144',
    'a=candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host', 'a=end-of-candidates', '',
  ].join('\r\n');
}

const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const fixed = (n: number, f: (i: number) => number): Bytes => Uint8Array.from({ length: n }, (_, i) => f(i) & 0xff);

const offerSdp = sdpText('offer-device-A', 'offer');
const answerSdp = sdpText('answer-device-B', 'answer');
/** Our nonce is pinned in place of the random source; the other side's is fixed. */
const ourNonce = fixed(32, (i) => i * 11 + 17);
const peerNonce = fixed(32, (i) => i * 3 + 200);
const vaultKey = fixed(32, (i) => i * 13 + 5);

/** A vault file that passes the receiver's checks (format, version, id, slots, entries) and is big enough for three chunks. */
const pad = Array.from({ length: 33_000 }, (_, i) => 'abcdefghijklmnopqrstuvwxyz0123456789'[(i * 7) % 36]).join('');
const vault = {
  format: 'luciverse.pevv', v: 1, id: 'vault-vector', created: 1, updated: 2, rev: 3,
  kdf: { alg: 'pbkdf2-sha256', iter: 600_000, salt: 'c2FsdA' }, slots: [], passkeys: [], require: { totp: false, passkey: false },
  totp: null, meta: { iv: 'bQ', ct: 'bWV0YQ' }, entries: [], pad,
} as unknown as VaultFile;
const vaultText = JSON.stringify(vault);
const vaultBytes = utf8(vaultText);

const TIMEOUTS: Partial<P2pTimeouts> = { hello: 2000, idle: 2000, hash: 2000, ack: 2000, confirm: 2000, ice: 50, grace: 0 };
const TERMINAL = ['done', 'failed', 'cancelled'];

/* ───────────── a channel and a peer connection the link can drive ───────────── */

class ScriptChannel extends EventTarget {
  readyState = 'open';
  binaryType = 'blob';
  bufferedAmount = 0;
  bufferedAmountLowThreshold = 0;
  readonly sent: Array<string | Uint8Array> = [];

  send(data: string | Uint8Array): void {
    this.sent.push(typeof data === 'string' ? data : new Uint8Array(data));
  }

  close(): void {
    this.readyState = 'closed';
  }

  /** The other side's message, as the browser delivers it: text, or an ArrayBuffer for a chunk. */
  receive(data: string | ArrayBuffer): void {
    this.dispatchEvent(new MessageEvent('message', { data }));
  }
}

class ScriptPc extends EventTarget {
  iceGatheringState = 'complete';
  connectionState = 'new';
  localDescription: { type: string; sdp: string } | null = null;
  ondatachannel: ((ev: { channel: RTCDataChannel }) => void) | null = null;
  onconnectionstatechange: (() => void) | null = null;
  readonly ch = new ScriptChannel();

  constructor(private readonly sdp: string) {
    super();
  }

  createDataChannel(): RTCDataChannel {
    return this.ch as unknown as RTCDataChannel;
  }

  async createOffer(): Promise<RTCSessionDescriptionInit> {
    return { type: 'offer', sdp: this.sdp };
  }

  async setLocalDescription(d: RTCSessionDescriptionInit): Promise<void> {
    this.localDescription = { type: d.type ?? '', sdp: d.sdp ?? '' };
  }

  async setRemoteDescription(): Promise<void> {}

  close(): void {
    this.connectionState = 'closed';
    this.ch.close();
  }
}

/** Waits until a condition holds (the link runs on promises and timers). */
async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error('timed out waiting for the link');
    await new Promise((r) => setTimeout(r, 1));
  }
}

const isText = (x: string | Uint8Array): x is string => typeof x === 'string';
const sentKinds = (ch: ScriptChannel): string[] => ch.sent.filter(isText).map((x) => (JSON.parse(x) as { t: string }).t);

/** Everything one side sent, in order: JSON messages as text, chunks as their lengths. */
type Event = { text: string } | { bin: number };
const events = (ch: ScriptChannel): Event[] => ch.sent.map((x) => (isText(x) ? { text: x } : { bin: x.byteLength }));

/** The sender's side of a file, as the other device delivers it: the header, the chunks, then the end. */
async function deliverFile(ch: ScriptChannel, bytes: Bytes): Promise<void> {
  ch.receive(JSON.stringify({ t: 'file', size: bytes.byteLength, chunks: Math.ceil(bytes.byteLength / 16384), sha256: await sha256Hex(bytes) }));
  for (let o = 0; o < bytes.byteLength; o += 16384) ch.receive(bytes.slice(o, Math.min(bytes.byteLength, o + 16384)).buffer);
  ch.receive(JSON.stringify({ t: 'end' }));
}

/** The scripted peer's messages. The hello and the proof carry the same nonce and MAC the other device would make. */
const helloFrom = (vaultHeld: boolean): string => JSON.stringify({ t: 'hello', v: 1, nonce: b64url(peerNonce), vault: vaultHeld });
const transcriptNow = () => transcript({ offerSdp, answerSdp, offerNonce: ourNonce, answerNonce: peerNonce });
async function proofFrom(): Promise<string> {
  const key = await hkdfKey();
  return JSON.stringify({ t: 'proof', mac: b64url(await proofMac(key, 'answer', transcriptNow())) });
}

/** The proof key the link derives (webrtc.ts proofKey): HKDF-SHA256 of the vault key, empty salt, info "pevv-p2p-v1". */
async function hkdfBits(): Promise<Bytes> {
  const ikm = await crypto.subtle.importKey('raw', vaultKey, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8('pevv-p2p-v1') }, ikm, 256));
}
async function hkdfKey(): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', await hkdfBits(), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

interface Run {
  ch: ScriptChannel;
  link: DirectLink;
  snaps: P2pSnapshot[];
  end: P2pSnapshot;
}

/** Offers from a vault device, with `script` playing the other device. Resolves once the link has ended. */
async function offerRun(
  merge: (remote: VaultFile) => Promise<boolean>,
  script: (r: { ch: ScriptChannel; link: DirectLink; snaps: P2pSnapshot[] }) => Promise<void>,
): Promise<Run> {
  const pc = new ScriptPc(offerSdp);
  const rtc = function ScriptRtc() { return pc; } as unknown as RtcCtor;
  const snaps: P2pSnapshot[] = [];
  const deps: P2pDeps = {
    localFile: () => vault,
    vaultKey: () => new Uint8Array(vaultKey),
    merge,
    onChange: (s) => snaps.push(s),
    rtc,
    timeouts: TIMEOUTS,
  };
  const link = await DirectLink.offer(deps);
  // The other device's answer, as the person reads it from its codes.
  await link.acceptAnswer(answerSdp);
  await script({ ch: pc.ch, link, snaps });
  await until(() => snaps.some((s) => TERMINAL.includes(s.phase)));
  return { ch: pc.ch, link, snaps, end: snaps.find((s) => TERMINAL.includes(s.phase))! };
}

const wordsShown = (snaps: P2pSnapshot[]) => (): boolean => snaps.some((s) => s.phase === 'words');
const sent = (ch: ScriptChannel, kind: string) => (): boolean => sentKinds(ch).includes(kind);

async function generate(): Promise<Record<string, unknown>> {
  // The link asks the random source for its 32-byte nonce, once per session. Pin that, so every run sends the same hello.
  const spy = vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((a: ArrayBufferView) => {
    new Uint8Array(a.buffer, a.byteOffset, a.byteLength).set(ourNonce.subarray(0, a.byteLength));
    return a;
  }) as unknown as typeof globalThis.crypto.getRandomValues);
  try {
    // 1. An empty device on the other side: the vault goes over after the six words.
    const empty = await offerRun(async () => true, async ({ ch, link, snaps }) => {
      await until(() => ch.sent.length >= 1);
      ch.receive(helloFrom(false));
      await until(wordsShown(snaps));
      link.confirmWords(true);
      ch.receive(JSON.stringify({ t: 'confirm' }));
      await until(sent(ch, 'end'));
      ch.receive(JSON.stringify({ t: 'ack', ok: true }));
    });
    expect(empty.end.phase).toBe('done');

    // 2. Two vault devices: both prove the key, the file goes over, the peer's merged copy comes back, and both finish.
    const both = await offerRun(async () => true, async ({ ch, link, snaps }) => {
      await until(() => ch.sent.length >= 1);
      ch.receive(helloFrom(true));
      await until(sent(ch, 'proof'));
      ch.receive(await proofFrom());
      await until(wordsShown(snaps));
      link.confirmWords(true);
      ch.receive(JSON.stringify({ t: 'confirm' }));
      await until(sent(ch, 'end'));
      ch.receive(JSON.stringify({ t: 'ack', ok: true }));
      await deliverFile(ch, vaultBytes);
    });
    expect(both.end.phase).toBe('done');

    // 3. The same, but this device refuses the copy that comes back: the other side is told, and the link fails.
    const refused = await offerRun(async () => false, async ({ ch, link, snaps }) => {
      await until(() => ch.sent.length >= 1);
      ch.receive(helloFrom(true));
      await until(sent(ch, 'proof'));
      ch.receive(await proofFrom());
      await until(wordsShown(snaps));
      link.confirmWords(true);
      ch.receive(JSON.stringify({ t: 'confirm' }));
      await until(sent(ch, 'end'));
      ch.receive(JSON.stringify({ t: 'ack', ok: true }));
      await deliverFile(ch, vaultBytes);
    });
    expect(refused.end).toMatchObject({ phase: 'failed', error: 'refused' });

    // 4. Cancelled once the words show: the other side is told why.
    const cancelled = await offerRun(async () => true, async ({ ch, link, snaps }) => {
      await until(() => ch.sent.length >= 1);
      ch.receive(helloFrom(false));
      await until(wordsShown(snaps));
      link.cancel();
    });
    expect(cancelled.end.phase).toBe('cancelled');

    const tx = transcriptNow();
    const words = empty.snaps.find((s) => s.phase === 'words')?.words ?? null;
    return {
      format: 'pevv-p2p-vectors',
      v: 1,
      source: 'tests/unit/pevv.p2p-vectors.test.ts (src/pevv/host/webrtc.ts, src/pevv/qr.ts)',
      sdp: { offer: offerSdp, answer: answerSdp },
      offerCodes: await sdpFrames(offerSdp),
      answerCodes: await sdpFrames(answerSdp),
      fingerprints: { offer: fingerprintsOf(offerSdp), answer: fingerprintsOf(answerSdp) },
      nonces: { offer: b64url(ourNonce), answer: b64url(peerNonce) },
      transcript: new TextDecoder().decode(tx),
      vaultKey: hex(vaultKey),
      proofKey: hex(await hkdfBits()),
      proofMac: {
        offer: b64url(await proofMac(await hkdfKey(), 'offer', tx)),
        answer: b64url(await proofMac(await hkdfKey(), 'answer', tx)),
      },
      words,
      file: {
        text: vaultText,
        size: vaultBytes.byteLength,
        chunkLengths: chunkBytes(vaultBytes).map((c) => c.byteLength),
        sha256: await sha256Hex(vaultBytes),
      },
      scenarios: {
        emptyPeer: { events: events(empty.ch) },
        bothVaults: { events: events(both.ch) },
        refusedBack: { events: events(refused.ch) },
        cancelled: { events: events(cancelled.ch) },
      },
    };
  } finally {
    spy.mockRestore();
  }
}

describe('direct sync vectors for the Android client (tests/shared/p2p.json)', () => {
  it('the vector file matches the TypeScript code, and every SDP code decodes to the exact description', async () => {
    const generated = await generate();
    if (WRITE) writeFileSync(OUT, `${JSON.stringify(generated, null, 2)}\n`);
    const stored = JSON.parse(readFileSync(OUT, 'utf8')) as Record<string, unknown>;
    // The SDP codes: each one reads back to the exact description. The gzip bytes may differ between runtimes, so they are not compared.
    expect(await unpackText(stored.offerCodes as string[])).toBe(offerSdp);
    expect(await unpackText(stored.answerCodes as string[])).toBe(answerSdp);
    expect(await unpackText(generated.offerCodes as string[])).toBe(offerSdp);
    const strip = (v: Record<string, unknown>) => ({ ...v, offerCodes: undefined, answerCodes: undefined });
    expect(strip(generated)).toEqual(strip(stored));
  });

  it('the file in the vectors is sent in the chunk sizes it names, and the six words are the ones the link shows', async () => {
    const stored = JSON.parse(readFileSync(OUT, 'utf8')) as {
      file: { chunkLengths: number[]; sha256: string };
      scenarios: { emptyPeer: { events: Array<{ bin: number }> } };
      words: string[];
    };
    const bins = stored.scenarios.emptyPeer.events.filter((e): e is { bin: number } => 'bin' in e).map((e) => e.bin);
    expect(bins).toEqual(stored.file.chunkLengths);
    expect(await sixWords(transcriptNow())).toEqual(stored.words);
    for (const w of stored.words) expect(EFF_SHORT).toContain(w);
  });
});
