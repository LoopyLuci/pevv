/**
 * Save a QR code (or a whole numbered sequence of them) as one PNG "sheet", and read such images back.
 *
 * The layout is fixed, and the Kotlin side (core/QrSheet.kt) draws and reads the same one; both are tested against
 * vectors/qr-sheet.json. The image is 8-bit grey, white background, every code with its 4-module quiet zone,
 * and for a sequence a printed "i/n" label under each code. A sheet has no secrets beyond what its codes carry.
 *
 * The loader reads any image that holds QR codes: a sheet made here, one made by the Android app, a screenshot, a
 * photo. It takes several images or a ZIP of them too. Frames are collected by the caller (FrameAssembler).
 */
import jsQR from 'jsqr';
import qrcode from 'qrcode-generator';
import { QR_LEVEL, QR_MARGIN } from './qr';

export const SHEET_PAD = 32;
export const SHEET_MAX_COLS = 6;
/** Up to this many codes the cells are large; past it they shrink so a big vault still gives a usable image. */
export const SHEET_BIG_UNTIL = 12;
export const SHEET_MAX_LAYOUT = 1000;

export interface SheetLayout {
  n: number;
  cols: number;
  rows: number;
  /** Side of one code cell in pixels. */
  cell: number;
  /** Height under each cell for the "i/n" label (0 for a single code). */
  labelH: number;
  glyph: number;
  width: number;
  height: number;
}

export function sheetLayout(n: number): SheetLayout {
  if (!Number.isInteger(n) || n < 1) throw new Error('qr-sheet-empty');
  let cols = 1;
  if (n > 1) { cols = 2; while (cols * cols < n && cols < SHEET_MAX_COLS) cols++; }
  const rows = Math.ceil(n / cols);
  const big = n <= SHEET_BIG_UNTIL;
  const cell = big ? 640 : 440;
  const labelH = n > 1 ? (big ? 72 : 52) : 0;
  const glyph = big ? 6 : 4;
  return { n, cols, rows, cell, labelH, glyph, width: SHEET_PAD * 2 + cols * cell, height: SHEET_PAD * 2 + rows * (cell + labelH) };
}

/** Top-left corner of cell `i` (the code area; the label sits under it). */
export function cellOrigin(l: SheetLayout, i: number): { x: number; y: number } {
  return { x: SHEET_PAD + (i % l.cols) * l.cell, y: SHEET_PAD + Math.floor(i / l.cols) * (l.cell + l.labelH) };
}

const GLYPHS: Record<string, string[]> = {
  '0': ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
  '/': ['00001', '00010', '00010', '00100', '01000', '01000', '10000'],
};

export interface Sheet { width: number; height: number; /** 8-bit grey, 255 = white, row by row. */ gray: Uint8Array; layout: SheetLayout }

function fillRect(s: Sheet, x: number, y: number, w: number, h: number, v: number): void {
  for (let r = y; r < y + h; r++) s.gray.fill(v, r * s.width + x, r * s.width + x + w);
}

function drawLabel(s: Sheet, text: string, cx: number, y: number): void {
  const g = s.layout.glyph;
  const w = text.length * 6 * g - g;
  let x = cx - Math.floor(w / 2);
  for (const ch of text) {
    const rows = GLYPHS[ch];
    if (rows) {
      for (let r = 0; r < 7; r++) for (let c = 0; c < 5; c++) if (rows[r]![c] === '1') fillRect(s, x + c * g, y + r * g, g, g, 0);
    }
    x += 6 * g;
  }
}

/** Draws the sheet: every text as its own QR (error correction M, 4-module quiet zone), numbered when there are several. */
export function renderSheet(texts: string[]): Sheet {
  const l = sheetLayout(texts.length);
  const s: Sheet = { width: l.width, height: l.height, gray: new Uint8Array(l.width * l.height).fill(255), layout: l };
  texts.forEach((text, i) => {
    const qr = qrcode(0, QR_LEVEL);
    qr.addData(text);
    qr.make();
    const m = qr.getModuleCount();
    const modules = m + 2 * QR_MARGIN;
    const scale = Math.max(1, Math.floor(l.cell / modules));
    const side = modules * scale;
    const o = cellOrigin(l, i);
    const ox = o.x + Math.floor((l.cell - side) / 2);
    const oy = o.y + Math.floor((l.cell - side) / 2);
    for (let r = 0; r < m; r++) for (let c = 0; c < m; c++) {
      if (qr.isDark(r, c)) fillRect(s, ox + (c + QR_MARGIN) * scale, oy + (r + QR_MARGIN) * scale, scale, scale, 0);
    }
    if (l.labelH > 0) drawLabel(s, `${i + 1}/${texts.length}`, o.x + Math.floor(l.cell / 2), o.y + l.cell + Math.floor((l.labelH - 7 * l.glyph) / 2));
  });
  return s;
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Uint8Array, start = 0): number {
  let c = start ^ 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

async function zlib(data: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const source = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(copy); c.close(); } });
  const reader = source.pipeThrough(stream as unknown as ReadableWritablePair<Uint8Array, Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) { chunks.push(value); n += value.byteLength; }
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.byteLength; }
  return out;
}

function chunk(type: string, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + body.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, body.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(body, 8);
  dv.setUint32(8 + body.length, crc32(out.subarray(4, 8 + body.length)));
  return out;
}

/** An 8-bit greyscale PNG (no filter, zlib deflate). */
export async function encodePng(s: Sheet): Promise<Uint8Array> {
  const raw = new Uint8Array((s.width + 1) * s.height);
  for (let y = 0; y < s.height; y++) raw.set(s.gray.subarray(y * s.width, (y + 1) * s.width), y * (s.width + 1) + 1);
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, s.width);
  dv.setUint32(4, s.height);
  ihdr[8] = 8; // bit depth; colour type 0 (grey) is the zero byte after it
  const parts = [new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', await zlib(raw, new CompressionStream('deflate'))), chunk('IEND', new Uint8Array(0))];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export type QrSaveKind = 'vault' | 'handoff' | 'totp' | 'invite' | 'pair';

/** `pevv-vault-qr-20261129.png` (local date). */
export function sheetFilename(kind: QrSaveKind, now = new Date()): string {
  const p = (v: number) => String(v).padStart(2, '0');
  return `pevv-${kind}-qr-${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}.png`;
}

/** The PNG for these codes, ready to save. */
export async function makeSheetPng(texts: string[]): Promise<Uint8Array> {
  return encodePng(renderSheet(texts));
}

/* ───────────────────────── reading ───────────────────────── */

export interface Pixels { width: number; height: number; data: Uint8ClampedArray }

/** The largest n whose sheet has exactly this size (several n share one size: 13 to 16 codes fill a 4 by 4 grid), or 0. */
export function sheetCountFor(width: number, height: number): number {
  let found = 0;
  for (let n = 1; n <= SHEET_MAX_LAYOUT; n++) {
    const l = sheetLayout(n);
    if (l.width === width && l.height === height) found = n;
  }
  return found;
}

function crop(px: Pixels, x: number, y: number, w: number, h: number, pad = 0): Pixels {
  const W = w + 2 * pad;
  const out = new Uint8ClampedArray(W * (h + 2 * pad) * 4).fill(255);
  for (let r = 0; r < h; r++) out.set(px.data.subarray(((y + r) * px.width + x) * 4, ((y + r) * px.width + x + w) * 4), ((r + pad) * W + pad) * 4);
  return { width: W, height: h + 2 * pad, data: out };
}

function readOne(px: Pixels): string | null {
  const plain = jsQR(px.data, px.width, px.height, { inversionAttempts: 'dontInvert' });
  if (plain?.data) return plain.data;
  const both = jsQR(px.data, px.width, px.height, { inversionAttempts: 'attemptBoth' });
  return both?.data || null;
}

interface Box { x0: number; y0: number; x1: number; y1: number }

/** Dark-pixel mask (1 where the pixel is darker than middle grey). */
function darkMask(px: Pixels): Uint8Array {
  const m = new Uint8Array(px.width * px.height);
  for (let i = 0; i < m.length; i++) m[i] = (px.data[i * 4]! + px.data[i * 4 + 1]! + px.data[i * 4 + 2]!) < 384 ? 1 : 0;
  return m;
}

const MIN_GAP = 16;

/** Splits a box along one axis at every run of at least MIN_GAP empty lines. Returns the tight boxes around what is left. */
function splitBox(mask: Uint8Array, width: number, b: Box, byRows: boolean): Box[] {
  const from = byRows ? b.y0 : b.x0;
  const to = byRows ? b.y1 : b.x1;
  const filled: boolean[] = [];
  for (let k = from; k < to; k++) {
    let any = false;
    if (byRows) { for (let x = b.x0; x < b.x1 && !any; x++) any = mask[k * width + x] === 1; }
    else { for (let y = b.y0; y < b.y1 && !any; y++) any = mask[y * width + k] === 1; }
    filled.push(any);
  }
  const spans: [number, number][] = [];
  let start = -1;
  let gap = 0;
  for (let i = 0; i <= filled.length; i++) {
    if (i < filled.length && filled[i]) {
      if (start < 0) start = i;
      gap = 0;
    } else if (start >= 0) {
      gap++;
      if (i === filled.length || gap >= MIN_GAP) { spans.push([start, i - gap]); start = -1; gap = 0; }
    }
  }
  return spans.map(([s, e]) => (byRows ? { x0: b.x0, x1: b.x1, y0: from + s, y1: from + e + 1 } : { y0: b.y0, y1: b.y1, x0: from + s, x1: from + e + 1 }));
}

function tight(mask: Uint8Array, width: number, b: Box): Box {
  let x0 = b.x1; let y0 = b.y1; let x1 = b.x0; let y1 = b.y0;
  for (let y = b.y0; y < b.y1; y++) for (let x = b.x0; x < b.x1; x++) {
    if (mask[y * width + x]) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
  }
  return { x0, y0, x1: x1 + 1, y1: y1 + 1 };
}

/** Separate blocks of ink (a QR with or without its label), found by cutting at wide empty bands, rows then columns, and so on. */
function inkBlocks(px: Pixels, limit: number): Box[] {
  const mask = darkMask(px);
  const leaves: Box[] = [];
  const walk = (b: Box, byRows: boolean, triedOther: boolean): void => {
    if (leaves.length >= limit || b.x1 <= b.x0 || b.y1 <= b.y0) return;
    const parts = splitBox(mask, px.width, b, byRows);
    if (parts.length > 1) { for (const p of parts) walk(p, !byRows, false); return; }
    if (!triedOther) { walk(parts[0] ?? b, !byRows, true); return; }
    leaves.push(tight(mask, px.width, parts[0] ?? b));
  };
  walk({ x0: 0, y0: 0, x1: px.width, y1: px.height }, true, false);
  return leaves;
}

function blank(px: Pixels, x: number, y: number, size: number): boolean {
  for (let r = y; r < y + size; r++) for (let c = x; c < x + size; c++) if (px.data[(r * px.width + c) * 4]! < 128) return false;
  return true;
}

/**
 * Reads every QR in the image, in no particular order. A sheet this app made is read cell by cell. Any other
 * image (a screenshot with several codes, a photo, a sheet from another tool) is cut into separate blocks of
 * ink and each block is read on its own, because one big image with many codes confuses the reader.
 */
export function decodeQrPixels(px: Pixels, maxCodes = 400): string[] {
  const found: string[] = [];
  const add = (t: string | null | undefined) => { if (t && !found.includes(t)) found.push(t); };
  const n = sheetCountFor(px.width, px.height);
  let missed = n === 0;
  if (n > 0) {
    const l = sheetLayout(n);
    for (let i = 0; i < n; i++) {
      const o = cellOrigin(l, i);
      const t = readOne(crop(px, o.x, o.y, l.cell, l.cell));
      if (t) add(t); else if (!blank(px, o.x, o.y, l.cell)) missed = true;
    }
  }
  if (!missed) return found;
  for (const b of inkBlocks(px, maxCodes)) {
    const w = b.x1 - b.x0;
    const h = b.y1 - b.y0;
    if (w < 21 || h < 21) continue;
    add(readOne(crop(px, b.x0, b.y0, w, h, 48)));
  }
  return found;
}

/* ZIP: just enough to read a zip of images (stored or deflated entries). */

const ZIP_MAX_ENTRIES = 500;
const ZIP_MAX_BYTES = 64 * 1024 * 1024;

export function isZip(b: Uint8Array): boolean { return b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4; }

export async function readZip(bytes: Uint8Array): Promise<{ name: string; data: Uint8Array }[]> {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65535); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('qr-damaged');
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  if (count > ZIP_MAX_ENTRIES) throw new Error('qr-damaged');
  const out: { name: string; data: Uint8Array }[] = [];
  let total = 0;
  for (let k = 0; k < count; k++) {
    if (p + 46 > bytes.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error('qr-damaged');
    const method = dv.getUint16(p + 10, true);
    const csize = dv.getUint32(p + 20, true);
    const usize = dv.getUint32(p + 24, true);
    const nlen = dv.getUint16(p + 28, true);
    const elen = dv.getUint16(p + 30, true);
    const clen = dv.getUint16(p + 32, true);
    const local = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(bytes.subarray(p + 46, p + 46 + nlen));
    p += 46 + nlen + elen + clen;
    if (name.endsWith('/')) continue;
    total += usize;
    if (total > ZIP_MAX_BYTES || local + 30 > bytes.length) throw new Error('qr-damaged');
    const start = local + 30 + dv.getUint16(local + 26, true) + dv.getUint16(local + 28, true);
    const body = bytes.subarray(start, start + csize);
    if (method === 0) out.push({ name, data: body });
    else if (method === 8) out.push({ name, data: await zlib(body, new DecompressionStream('deflate-raw')) });
  }
  return out;
}

/** Decode an image file with the browser (PNG, JPEG, WebP, ...) into pixels. */
async function imagePixels(blob: Blob): Promise<Pixels> {
  const bmp = await createImageBitmap(blob);
  try {
    const canvas = document.createElement('canvas');
    canvas.width = bmp.width;
    canvas.height = bmp.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('qr-damaged');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bmp, 0, 0);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return { width: img.width, height: img.height, data: img.data };
  } finally { bmp.close?.(); }
}

const IMAGE_NAME = /\.(png|jpe?g|webp|gif|bmp)$/i;

/** Every QR text found in these files: images, or a ZIP of images. Throws `qr-damaged` when there is none. */
export async function decodeQrFiles(files: Blob[]): Promise<string[]> {
  const texts: string[] = [];
  const addFrom = async (blob: Blob) => {
    try { for (const t of decodeQrPixels(await imagePixels(blob))) if (!texts.includes(t)) texts.push(t); } catch { /* not an image */ }
  };
  for (const f of files) {
    const head = new Uint8Array(await f.slice(0, 4).arrayBuffer());
    if (isZip(head)) {
      for (const e of await readZip(new Uint8Array(await f.arrayBuffer()))) {
        if (IMAGE_NAME.test(e.name)) await addFrom(new Blob([new Uint8Array(e.data)]));
      }
    } else await addFrom(f);
  }
  if (!texts.length) throw new Error('qr-damaged');
  return texts;
}
