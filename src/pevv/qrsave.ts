/** Put a QR sheet PNG in a file: a save dialog where the page can open one, otherwise a plain download. */
import { makeSheetPng, sheetFilename, type QrSaveKind } from './qrsheet';

type Picker = (o: { suggestedName: string; types: { description: string; accept: Record<string, string[]> }[] }) => Promise<{ createWritable: () => Promise<{ write: (b: Blob) => Promise<void>; close: () => Promise<void> }> }>;

/** The browser's own file dialog (web and the desktop webview). The extension popup closes when a dialog opens, so it downloads instead. */
function picker(): Picker | null {
  if (typeof location !== 'undefined' && ['chrome-extension:', 'moz-extension:'].includes(location.protocol)) return null;
  const f = (globalThis as { showSaveFilePicker?: Picker }).showSaveFilePicker;
  return typeof f === 'function' ? f.bind(globalThis) : null;
}

export function downloadBytes(bytes: Uint8Array, name: string, type = 'image/png'): void {
  const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

/** Renders the sheet for these codes and saves it. Returns false when the person closed the dialog. */
export async function saveQrImage(texts: string[], kind: QrSaveKind, now = new Date()): Promise<boolean> {
  const name = sheetFilename(kind, now);
  const png = await makeSheetPng(texts);
  const pick = picker();
  if (pick) {
    try {
      const h = await pick({ suggestedName: name, types: [{ description: 'PNG image', accept: { 'image/png': ['.png'] } }] });
      const w = await h.createWritable();
      await w.write(new Blob([new Uint8Array(png)], { type: 'image/png' }));
      await w.close();
      return true;
    } catch (e) {
      if ((e as Error).name === 'AbortError') return false;
      // The dialog is not available here (blocked, no gesture): fall back to a download.
    }
  }
  downloadBytes(png, name);
  return true;
}
