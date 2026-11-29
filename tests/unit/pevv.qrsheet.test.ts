/** Saved QR sheets: layout, PNG, and reading them back (shared vectors with the Android tests, QrSheetTest.kt). */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import type { VaultFile } from '@/pevv/model';
import { FrameAssembler, packVault, parseScan, unpackFrames } from '@/pevv/qr';
import { cellOrigin, crc32, decodeQrPixels, encodePng, isZip, makeSheetPng, readZip, renderSheet, sheetCountFor, sheetFilename, sheetLayout, type Pixels } from '@/pevv/qrsheet';

const file = join(process.cwd(), 'android', 'app', 'src', 'test', 'resources', 'vectors', 'qr-sheet.json');
const LAYOUT_COUNTS = [1, 2, 3, 4, 5, 9, 12, 13, 40, 100];
const ALPHA = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-'.repeat(8);
const FIXTURE_FRAMES = [0, 1, 2, 3, 4].map((i) => `PEVV1|${i}|5|0badc0de|${ALPHA.slice(i * 3, i * 3 + 260)}`);

function vault(extra: string): VaultFile {
  return {
    format: 'luciverse.pevv', v: 1, id: 'vault-sheet', created: 1, updated: 2, rev: 4,
    kdf: { alg: 'pbkdf2-sha256', iter: 600_000, salt: 'c2FsdA' },
    slots: [{ id: 'slot', type: 'password', wrapped: { iv: 'aXY', ct: 'Y3Q' + extra } }],
    passkeys: [], require: { totp: false, passkey: false }, totp: null, meta: { iv: 'bQ', ct: 'bWV0YQ' }, entries: [],
  };
}

function toRgba(gray: Uint8Array): Uint8ClampedArray {
  const out = new Uint8ClampedArray(gray.length * 4);
  for (let i = 0; i < gray.length; i++) out.set([gray[i]!, gray[i]!, gray[i]!, 255], i * 4);
  return out;
}

/** Reads back an 8-bit grey PNG made without filters (what encodePng and the Kotlin side write). */
function pngPixels(png: Uint8Array): Pixels {
  expect([...png.subarray(0, 8)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
  const dv = new DataView(png.buffer, png.byteOffset, png.byteLength);
  let p = 8;
  let width = 0;
  let height = 0;
  const idat: Uint8Array[] = [];
  while (p < png.length) {
    const len = dv.getUint32(p);
    const type = String.fromCharCode(...png.subarray(p + 4, p + 8));
    const body = png.subarray(p + 8, p + 8 + len);
    expect(dv.getUint32(p + 8 + len)).toBe(crc32(png.subarray(p + 4, p + 8 + len)));
    if (type === 'IHDR') { width = dv.getUint32(p + 8); height = dv.getUint32(p + 12); expect([body[8], body[9]]).toEqual([8, 0]); }
    if (type === 'IDAT') idat.push(body);
    p += 12 + len;
  }
  const raw = inflateSync(Buffer.concat(idat));
  const gray = new Uint8Array(width * height);
  for (let y = 0; y < height; y++) {
    expect(raw[y * (width + 1)]).toBe(0);
    gray.set(raw.subarray(y * (width + 1) + 1, (y + 1) * (width + 1)), y * width);
  }
  return { width, height, data: toRgba(gray) };
}

const sorted = (a: string[]) => [...a].sort();

describe('fixture writer', () => {
  it('(re)writes the shared vectors when PEVV_WRITE_FIXTURES=1 (or the file is missing)', async () => {
    if (process.env.PEVV_WRITE_FIXTURES !== '1' && existsSync(file)) return;
    const png = await encodePng(renderSheet(FIXTURE_FRAMES));
    const layouts = LAYOUT_COUNTS.map((n) => { const l = sheetLayout(n); return { n, cols: l.cols, rows: l.rows, cell: l.cell, labelH: l.labelH, width: l.width, height: l.height }; });
    writeFileSync(file, JSON.stringify({ layouts, frames: FIXTURE_FRAMES, png: Buffer.from(png).toString('base64') }, null, 1) + '\n');
  });
});

describe('QR sheet layout', () => {
  it('matches the shared vectors', () => {
    const v = JSON.parse(readFileSync(file, 'utf8')) as { layouts: Record<string, number>[] };
    expect(v.layouts.map((l) => l.n)).toEqual(LAYOUT_COUNTS);
    for (const want of v.layouts) {
      const l = sheetLayout(want.n!);
      expect({ n: l.n, cols: l.cols, rows: l.rows, cell: l.cell, labelH: l.labelH, width: l.width, height: l.height }).toEqual(want);
    }
  });

  it('puts cells in order, row by row, inside the image', () => {
    for (const n of LAYOUT_COUNTS) {
      const l = sheetLayout(n);
      for (let i = 0; i < n; i++) {
        const o = cellOrigin(l, i);
        expect(o.x + l.cell).toBeLessThanOrEqual(l.width);
        expect(o.y + l.cell + l.labelH).toBeLessThanOrEqual(l.height);
      }
      expect(sheetCountFor(l.width, l.height)).toBeGreaterThanOrEqual(n);
    }
    expect(sheetCountFor(123, 456)).toBe(0);
    expect(() => sheetLayout(0)).toThrow();
  });

  it('names files pevv-<kind>-qr-YYYYMMDD.png', () => {
    expect(sheetFilename('vault', new Date(2026, 10, 29))).toBe('pevv-vault-qr-20261129.png');
    expect(sheetFilename('totp', new Date(2027, 0, 5))).toBe('pevv-totp-qr-20270105.png');
  });
});

describe('QR sheet image', () => {
  it('is a valid white-background PNG with a label under each code of a sequence', async () => {
    const px = pngPixels(await makeSheetPng(FIXTURE_FRAMES));
    const l = sheetLayout(5);
    expect([px.width, px.height]).toEqual([l.width, l.height]);
    expect(px.data[0]).toBe(255);
    const o = cellOrigin(l, 0);
    let dark = 0;
    for (let y = o.y + l.cell; y < o.y + l.cell + l.labelH; y++) for (let x = o.x; x < o.x + l.cell; x++) if (px.data[(y * px.width + x) * 4] === 0) dark++;
    expect(dark).toBeGreaterThan(100);
    expect(sheetLayout(1).labelH).toBe(0);
  });

  it('round-trips a vault through one sheet into the assembler and back', async () => {
    const original = vault(Buffer.from(crypto.getRandomValues(new Uint8Array(2200))).toString('base64url'));
    const frames = await packVault(original);
    expect(frames.length).toBeGreaterThan(3);
    const sheet = renderSheet(frames);
    const texts = decodeQrPixels({ width: sheet.width, height: sheet.height, data: toRgba(sheet.gray) });
    expect(sorted(texts)).toEqual(sorted(frames));
    const asm = new FrameAssembler();
    let last = null;
    for (const t of [...texts].reverse()) { const hit = parseScan(t); if (hit?.kind === 'frame') last = asm.add(hit.frame); }
    expect(last?.complete).toBe(true);
    expect(await unpackFrames(asm.frames())).toEqual(original);
  });

  it('reads a sheet through a real PNG, and a single code', async () => {
    const handoff = 'https://pevv.example/app?pevvq=H.' + 'k'.repeat(43) + '#pevvq=H.' + 'k'.repeat(43);
    expect(decodeQrPixels(pngPixels(await makeSheetPng([handoff])))).toEqual([handoff]);
    expect(sorted(decodeQrPixels(pngPixels(await makeSheetPng(FIXTURE_FRAMES))))).toEqual(sorted(FIXTURE_FRAMES));
  });

  it('reads a many-frame sheet (smaller cells)', () => {
    const frames = Array.from({ length: 14 }, (_, i) => `PEVV1|${i}|14|0badc0de|${ALPHA.slice(i, i + 260)}`);
    const sheet = renderSheet(frames);
    expect(sheet.layout.cell).toBe(440);
    expect(sorted(decodeQrPixels({ width: sheet.width, height: sheet.height, data: toRgba(sheet.gray) }))).toEqual(sorted(frames));
  });

  it('still finds every code when the image has no known layout', () => {
    const sheet = renderSheet(FIXTURE_FRAMES);
    const rgba = toRgba(sheet.gray);
    const shift = 7;
    const w = sheet.width + shift;
    const data = new Uint8ClampedArray(w * sheet.height * 4).fill(255);
    for (let y = 0; y < sheet.height; y++) data.set(rgba.subarray(y * sheet.width * 4, (y + 1) * sheet.width * 4), (y * w + shift) * 4);
    expect(sheetCountFor(w, sheet.height)).toBe(0);
    expect(sorted(decodeQrPixels({ width: w, height: sheet.height, data }))).toEqual(sorted(FIXTURE_FRAMES));
  });

  it('reads the sheet image stored in the shared vectors', () => {
    const v = JSON.parse(readFileSync(file, 'utf8')) as { frames: string[]; png: string };
    expect(v.frames).toEqual(FIXTURE_FRAMES);
    expect(sorted(decodeQrPixels(pngPixels(new Uint8Array(Buffer.from(v.png, 'base64')))))).toEqual(sorted(FIXTURE_FRAMES));
  });

  it('returns nothing for an image without a code', () => {
    expect(decodeQrPixels({ width: 50, height: 50, data: new Uint8ClampedArray(50 * 50 * 4).fill(255) })).toEqual([]);
  });
});

describe('ZIP of images', () => {
  /** A stored (uncompressed) zip, enough to test the reader. */
  function zip(entries: { name: string; data: Uint8Array }[]): Uint8Array {
    const parts: Uint8Array[] = [];
    const central: Uint8Array[] = [];
    let offset = 0;
    for (const e of entries) {
      const name = new TextEncoder().encode(e.name);
      const lh = new Uint8Array(30 + name.length);
      const dv = new DataView(lh.buffer);
      dv.setUint32(0, 0x04034b50, true); dv.setUint32(14, crc32(e.data), true); dv.setUint32(18, e.data.length, true); dv.setUint32(22, e.data.length, true); dv.setUint16(26, name.length, true);
      lh.set(name, 30);
      const ch = new Uint8Array(46 + name.length);
      const cd = new DataView(ch.buffer);
      cd.setUint32(0, 0x02014b50, true); cd.setUint32(16, crc32(e.data), true); cd.setUint32(20, e.data.length, true); cd.setUint32(24, e.data.length, true); cd.setUint16(28, name.length, true); cd.setUint32(42, offset, true);
      ch.set(name, 46);
      parts.push(lh, e.data);
      central.push(ch);
      offset += lh.length + e.data.length;
    }
    const size = central.reduce((n, c) => n + c.length, 0);
    const end = new Uint8Array(22);
    const ed = new DataView(end.buffer);
    ed.setUint32(0, 0x06054b50, true); ed.setUint16(8, entries.length, true); ed.setUint16(10, entries.length, true); ed.setUint32(12, size, true); ed.setUint32(16, offset, true);
    return new Uint8Array(Buffer.concat([...parts, ...central, end]));
  }

  it('reads the images inside, and recognises a zip', async () => {
    const a = await makeSheetPng(['one']);
    const z = zip([{ name: 'a/pevv-vault-qr-1.png', data: a }, { name: 'b.bin', data: new Uint8Array([1, 2, 3]) }]);
    expect(isZip(z)).toBe(true);
    expect(isZip(a)).toBe(false);
    const got = await readZip(z);
    expect(got.map((e) => e.name)).toEqual(['a/pevv-vault-qr-1.png', 'b.bin']);
    expect(Buffer.from(got[0]!.data).equals(Buffer.from(a))).toBe(true);
  });

  it('rejects a damaged zip', async () => {
    await expect(readZip(new Uint8Array(100).fill(7))).rejects.toThrow('qr-damaged');
  });
});

describe('saving the image', () => {
  it('downloads a PNG named for the kind and date when there is no file dialog', async () => {
    const { saveQrImage } = await import('@/pevv/qrsave');
    const made: Blob[] = [];
    const names: string[] = [];
    const url = URL as unknown as { createObjectURL: (b: Blob) => string; revokeObjectURL: (u: string) => void };
    const before = [url.createObjectURL, url.revokeObjectURL];
    url.createObjectURL = (b: Blob) => { made.push(b); return 'blob:test'; };
    url.revokeObjectURL = () => undefined;
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) { names.push(this.download); };
    try {
      expect(await saveQrImage(['hello'], 'totp', new Date(2026, 10, 29))).toBe(true);
    } finally {
      HTMLAnchorElement.prototype.click = click;
      [url.createObjectURL, url.revokeObjectURL] = before as [typeof url.createObjectURL, typeof url.revokeObjectURL];
    }
    expect(names).toEqual(['pevv-totp-qr-20261129.png']);
    expect(made).toHaveLength(1);
    expect(made[0]!.type).toBe('image/png');
    expect(made[0]!.size).toBeGreaterThan(1000);
  });
});
