/**
 * Direct device sync, the pure parts (docs/SYNC.md, "Direct link (no server)"): the SDP codes, the HMAC proof bound to
 * the DTLS fingerprints, the six words, chunks with the whole-file hash, and the STUN setting. The protocol over a
 * mocked RTCPeerConnection pair is in pevv.p2p-state.test.ts.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { randomBytes } from '@/pevv/bytes';
import { PSTR } from '@/pevv/i18n';
import { EFF_SHORT } from '@/pevv/words';
import {
  BUFFER_HIGH, CHUNK_BYTES, P2pError, Reassembly, SdpCollector, chunkBytes, checkSdp, loadStunUrl, proofCheck, proofKey, proofMac,
  saveStunUrl, sdpFrames, sha256Hex, sixWords, transcript, validStunUrl, webRtcAvailable,
} from '@/pevv/host/webrtc';

/** A session description in the shape browsers produce for a data channel, with a fingerprint derived from `seed`. */
function sdpText(seed: string, role: 'offer' | 'answer'): string {
  const fp = Array.from({ length: 32 }, (_, i) => ((seed.charCodeAt(i % seed.length) + i * 7) & 0xff).toString(16).padStart(2, '0').toUpperCase()).join(':');
  return [
    'v=0', `o=- ${seed.length} 2 IN IP4 127.0.0.1`, 's=-', 't=0 0', 'a=group:BUNDLE 0', 'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0', 'a=ice-ufrag:abcd', `a=ice-pwd:${'p'.repeat(24)}`,
    `a=fingerprint:sha-256 ${fp}`, `a=setup:${role === 'offer' ? 'actpass' : 'active'}`, 'a=sctp-port:5000', 'a=max-message-size:262144',
    'a=candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host', 'a=end-of-candidates', '',
  ].join('\r\n');
}

const offerA = sdpText('offer-device-A', 'offer');
const answerB = sdpText('answer-device-B', 'answer');

describe('direct sync codes', () => {
  it('a connection description round-trips through the QR frames, in any order', async () => {
    const frames = await sdpFrames(offerA);
    expect(frames.length).toBeGreaterThan(1);
    for (const f of frames) expect(f.startsWith('PEVV1|')).toBe(true);
    const c = new SdpCollector();
    let out: string | null = null;
    for (const f of [...frames].reverse()) {
      const r = await c.feed(f);
      if (r?.sdp) out = r.sdp;
    }
    expect(out).toBe(offerA);
  });

  it('reads pasted text that holds the whole set in one go', async () => {
    const frames = await sdpFrames(answerB);
    const r = await new SdpCollector().feed(`  ${frames.join('\n')}\n`);
    expect(r?.sdp).toBe(answerB);
    expect(r?.got).toBe(frames.length);
  });

  it('reports progress until the set is complete, and ignores text that is not a code', async () => {
    const frames = await sdpFrames(offerA);
    const c = new SdpCollector();
    expect(await c.feed(frames[0]!)).toEqual({ got: 1, need: frames.length, sdp: null });
    expect(await c.feed('not a code at all')).toBeNull();
  });

  it('refuses a damaged set, then reads a good one after it', async () => {
    const frames = await sdpFrames(offerA);
    // Change one character in the middle of the first frame's data (not a padding bit that decodes the same).
    const first = frames[0]!;
    const mid = first.slice(0, 40) + (first[40] === 'A' ? 'B' : 'A') + first.slice(41);
    const c = new SdpCollector();
    await expect(c.feed([mid, ...frames.slice(1)].join('\n'))).rejects.toThrow(/qr-damaged/);
    expect((await c.feed(frames.join('\n')))?.sdp).toBe(offerA);
  });

  it('refuses anything that is not a session description with a fingerprint', async () => {
    await expect(sdpFrames('hello there')).rejects.toThrow('bad-code');
    expect(() => checkSdp('v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n')).toThrow('bad-code');
    expect(() => checkSdp(offerA)).not.toThrow();
  });

  it('packs a typical description into a few codes, not dozens', async () => {
    expect((await sdpFrames(offerA)).length).toBeLessThan(10);
  });
});

describe('the HMAC proof', () => {
  const offerNonce = randomBytes(32);
  const answerNonce = randomBytes(32);
  const tx = transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce, answerNonce });

  it('the right vault passes: the other device derives the same key and checks the MAC', async () => {
    const vaultKey = randomBytes(32);
    const mine = await proofKey(vaultKey);
    const theirs = await proofKey(new Uint8Array(vaultKey));
    const mac = await proofMac(mine, 'offer', tx);
    expect(await proofCheck(theirs, 'offer', tx, mac)).toBe(true);
  });

  it('a wrong vault fails', async () => {
    const mac = await proofMac(await proofKey(randomBytes(32)), 'offer', tx);
    expect(await proofCheck(await proofKey(randomBytes(32)), 'offer', tx, mac)).toBe(false);
  });

  it('a fingerprint mismatch fails, as a swapped code or a man in the middle would cause', async () => {
    const key = randomBytes(32);
    const mac = await proofMac(await proofKey(key), 'offer', tx);
    // The other device saw a different answer (its fingerprint was replaced on the way).
    const swapped = transcript({ offerSdp: offerA, answerSdp: sdpText('attacker-device', 'answer'), offerNonce, answerNonce });
    expect(await proofCheck(await proofKey(key), 'offer', swapped, mac)).toBe(false);
    // The offer's own fingerprint changed.
    const swappedOffer = transcript({ offerSdp: sdpText('attacker-offer', 'offer'), answerSdp: answerB, offerNonce, answerNonce });
    expect(await proofCheck(await proofKey(key), 'offer', swappedOffer, mac)).toBe(false);
    // The untouched transcript still passes.
    expect(await proofCheck(await proofKey(key), 'offer', tx, mac)).toBe(true);
  });

  it('a proof is bound to its role, so it cannot be sent back as the other side', async () => {
    const key = await proofKey(randomBytes(32));
    const mac = await proofMac(key, 'offer', tx);
    expect(await proofCheck(key, 'answer', tx, mac)).toBe(false);
  });

  it('a proof is bound to this session\'s nonces, so a recorded one does not replay', async () => {
    const key = randomBytes(32);
    const mac = await proofMac(await proofKey(key), 'answer', tx);
    const later = transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce, answerNonce: randomBytes(32) });
    expect(await proofCheck(await proofKey(key), 'answer', later, mac)).toBe(false);
  });
});

describe('the six words', () => {
  it('both devices derive the same six words from the same exchange', async () => {
    const nOffer = randomBytes(32);
    const nAnswer = randomBytes(32);
    // Device A made the offer: its own description is the offer and it received B's answer as text.
    const seenByA = await sixWords(transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce: nOffer, answerNonce: nAnswer }));
    // Device B answered: it received A's offer as text and its own description is the answer. Same two texts, same nonces.
    const seenByB = await sixWords(transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce: nOffer, answerNonce: nAnswer }));
    expect(seenByB).toEqual(seenByA);
    expect(seenByA).toHaveLength(6);
    for (const w of seenByA) expect(EFF_SHORT).toContain(w);
  });

  it('change when a fingerprint or a nonce changes, so a swapped code shows different words', async () => {
    const offerNonce = randomBytes(32);
    const answerNonce = randomBytes(32);
    const base = await sixWords(transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce, answerNonce }));
    const swapped = await sixWords(transcript({ offerSdp: offerA, answerSdp: sdpText('other', 'answer'), offerNonce, answerNonce }));
    const renonced = await sixWords(transcript({ offerSdp: offerA, answerSdp: answerB, offerNonce, answerNonce: randomBytes(32) }));
    expect(swapped).not.toEqual(base);
    expect(renonced).not.toEqual(base);
  });

  it('refuses an exchange whose description has no fingerprint', () => {
    expect(() => transcript({ offerSdp: 'v=0', answerSdp: answerB, offerNonce: randomBytes(32), answerNonce: randomBytes(32) })).toThrow(P2pError);
  });
});

describe('chunks and the whole-file hash', () => {
  it('cuts 16 KiB chunks, the last one may be shorter, and puts back the same bytes', async () => {
    const bytes = randomBytes(CHUNK_BYTES * 3 + 17);
    const chunks = chunkBytes(bytes);
    expect(chunks.map((c) => c.byteLength)).toEqual([CHUNK_BYTES, CHUNK_BYTES, CHUNK_BYTES, 17]);
    const rx = new Reassembly({ size: bytes.byteLength, chunks: chunks.length, sha256: await sha256Hex(bytes) });
    for (const c of chunks) rx.add(c);
    expect(await rx.finish()).toEqual(bytes);
  });

  it('handles a file of exactly one chunk and of a whole number of chunks', async () => {
    for (const size of [CHUNK_BYTES, CHUNK_BYTES * 2]) {
      const bytes = randomBytes(size);
      const chunks = chunkBytes(bytes);
      expect(chunks).toHaveLength(size / CHUNK_BYTES);
      const rx = new Reassembly({ size, chunks: chunks.length, sha256: await sha256Hex(bytes) });
      for (const c of chunks) rx.add(c);
      expect(await rx.finish()).toEqual(bytes);
    }
  });

  it('refuses a file with one byte changed anywhere, by the whole-file hash', async () => {
    const bytes = randomBytes(CHUNK_BYTES * 2 + 5);
    const sha = await sha256Hex(bytes);
    const chunks = chunkBytes(bytes).map((c) => new Uint8Array(c));
    chunks[1]![100] = (chunks[1]![100]! ^ 0x01) & 0xff;
    const rx = new Reassembly({ size: bytes.byteLength, chunks: chunks.length, sha256: sha });
    for (const c of chunks) rx.add(c);
    await expect(rx.finish()).rejects.toMatchObject({ code: 'hash-mismatch' });
  });

  it('refuses a chunk of the wrong size, and a file with a chunk missing', async () => {
    const bytes = randomBytes(CHUNK_BYTES * 2 + 5);
    const chunks = chunkBytes(bytes);
    const rx = new Reassembly({ size: bytes.byteLength, chunks: chunks.length, sha256: await sha256Hex(bytes) });
    expect(() => rx.add(chunks[0]!.subarray(0, 10))).toThrow(P2pError);
    const short = new Reassembly({ size: bytes.byteLength, chunks: chunks.length, sha256: await sha256Hex(bytes) });
    short.add(chunks[0]!);
    await expect(short.finish()).rejects.toMatchObject({ code: 'bad-chunk' });
  });

  it('has no size cap: a 6 MiB file goes through the same path', async () => {
    // getRandomValues stops at 64 KiB, so a patterned buffer stands in for random bytes here.
    const bytes = new Uint8Array(new ArrayBuffer(6 * 1024 * 1024));
    for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 31 + (i >>> 9)) & 0xff;
    expect(bytes.byteLength).toBeGreaterThan(BUFFER_HIGH);
    const chunks = chunkBytes(bytes);
    const rx = new Reassembly({ size: bytes.byteLength, chunks: chunks.length, sha256: await sha256Hex(bytes) });
    for (const c of chunks) rx.add(c);
    expect((await rx.finish()).byteLength).toBe(bytes.byteLength);
  });
});

describe('the STUN address (off by default)', () => {
  beforeEach(() => localStorage.clear());

  it('is off until the person sets one, so no server is named by default', () => {
    expect(loadStunUrl()).toBeNull();
  });

  it('accepts stun: and stuns: addresses with a host name, an IP or a port, and nothing else', () => {
    expect(validStunUrl('stun:stun.example.org:3478')).toBe(true);
    expect(validStunUrl('stuns:192.0.2.10')).toBe(true);
    expect(validStunUrl('stun:[2001:db8::1]:3478')).toBe(true);
    expect(validStunUrl('turn:turn.example.org')).toBe(false);
    expect(validStunUrl('https://example.org')).toBe(false);
    expect(validStunUrl('stun:host name')).toBe(false);
  });

  it('saves a valid address, refuses an invalid one, and clears back to off', () => {
    expect(saveStunUrl('stun:stun.example.org:3478')).toBe(true);
    expect(loadStunUrl()).toBe('stun:stun.example.org:3478');
    expect(saveStunUrl('turn:relay.example.org')).toBe(false);
    expect(loadStunUrl()).toBe('stun:stun.example.org:3478');
    expect(saveStunUrl(null)).toBe(true);
    expect(loadStunUrl()).toBeNull();
  });

  it('reports no WebRTC in this test environment (jsdom has no RTCPeerConnection)', () => {
    expect(webRtcAvailable()).toBe(false);
  });
});

describe('the direct sync strings', () => {
  it('English and Spanish have the same p2p keys, and the card has its strings', () => {
    const keys = (l: 'en' | 'es') => Object.keys(PSTR[l]).filter((k) => k.startsWith('p2p')).sort();
    expect(keys('en').length).toBeGreaterThan(40);
    expect(keys('es')).toEqual(keys('en'));
    expect(PSTR.es.p2pStart).toMatch(/mostrar/);
  });
});
