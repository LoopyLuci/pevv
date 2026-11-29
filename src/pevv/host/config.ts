/**
 * Build-time configuration. Everything here is optional: with nothing set PEVV
 * is fully local (no network at all) and the sync / vault-QR relay features
 * report themselves as unavailable. See docs/SYNC_SELF_HOSTING.md.
 */
const env = import.meta.env as Record<string, string | undefined>;

const clean = (v: string | undefined): string => (v ?? '').trim();

/** Base URL of your Supabase project (https://<ref>.supabase.co). Empty = sync off. */
export const SYNC_URL = clean(env.VITE_PEVV_SYNC_URL).replace(/\/+$/, '');
/** The project's anon (public) key. Row Level Security is what protects the data, not this key. */
export const SYNC_ANON_KEY = clean(env.VITE_PEVV_SYNC_ANON_KEY);
/**
 * Public https URL of your hosted PEVV web app, for vault-QR links that another phone can open
 * (the extension, the desktop app and localhost cannot be opened from another device). Empty = the QR carries the bare code.
 */
export const PUBLIC_URL = clean(env.VITE_PEVV_PUBLIC_URL);

const RUNTIME_KEY = 'pevv-sync-server';

/**
 * Check a sync server address typed by the user: https only, no credentials, no query. Returns the origin plus any path,
 * without a trailing slash, or null when it is not acceptable.
 */
export function validateSyncUrl(raw: string): string | null {
  let u: URL;
  try { u = new URL(raw.trim()); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname || u.username || u.password || u.search || u.hash) return null;
  return `${u.origin}${u.pathname}`.replace(/\/+$/, '');
}

/** The server the user entered in Settings (this device only), or null. Never throws. */
export function runtimeSync(): { url: string; key: string } | null {
  try {
    const raw = globalThis.localStorage?.getItem(RUNTIME_KEY);
    if (!raw) return null;
    const o = JSON.parse(raw) as { url?: unknown; key?: unknown };
    const url = typeof o.url === 'string' ? validateSyncUrl(o.url) : null;
    const key = typeof o.key === 'string' ? o.key.trim() : '';
    return url && key ? { url, key } : null;
  } catch { return null; }
}

/** Save the user's own server (the anon key is public by design; it is kept next to the URL on this device). Throws 'sync-url-invalid' / 'sync-key-invalid'. */
export function setRuntimeSync(url: string, key: string): void {
  const u = validateSyncUrl(url);
  if (!u) throw new Error('sync-url-invalid');
  const k = key.trim();
  if (!k || /\s/.test(k)) throw new Error('sync-key-invalid');
  globalThis.localStorage.setItem(RUNTIME_KEY, JSON.stringify({ url: u, key: k }));
}

export function clearRuntimeSync(): void {
  try { globalThis.localStorage?.removeItem(RUNTIME_KEY); } catch { /* ignore */ }
}

/** The sync server in use: the one entered in Settings wins over the one baked into the build. */
export function syncUrl(): string { return runtimeSync()?.url ?? SYNC_URL; }
export function syncAnonKey(): string { return runtimeSync()?.key ?? SYNC_ANON_KEY; }

/** True when both sync values are present (from the build or from Settings). */
export function syncConfigured(): boolean {
  return !!syncUrl() && !!syncAnonKey();
}
