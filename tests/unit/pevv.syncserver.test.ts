/** The runtime "Sync server" setting and the clear "server is not set up" error (no silent fallback to unsafe writes). */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { clearRuntimeSync, runtimeSync, setRuntimeSync, syncAnonKey, syncConfigured, syncUrl, validateSyncUrl } from '@/pevv/host/config';
import { CLOUD_PATHS, useCloudFiles } from '@/pevv/host/cloud';
import { serverNotSetUp, useSyncStatus } from '@/pevv/syncStatus';
import { PSTR } from '@/pevv/i18n';

afterEach(() => { clearRuntimeSync(); vi.unstubAllGlobals(); });

describe('runtime sync server', () => {
  it('accepts only https URLs', () => {
    expect(validateSyncUrl('https://abc.supabase.co/')).toBe('https://abc.supabase.co');
    expect(validateSyncUrl(' https://sync.example.com/base/ ')).toBe('https://sync.example.com/base');
    for (const bad of ['http://abc.supabase.co', 'ftp://x.y', 'abc.supabase.co', '', 'https://u:p@x.y', 'https://x.y/?a=1', 'javascript:alert(1)']) expect(validateSyncUrl(bad)).toBeNull();
  });

  it('stores, reads and clears the settings; they turn sync on', () => {
    expect(syncConfigured()).toBe(false);
    expect(() => setRuntimeSync('http://x.y', 'k')).toThrow('sync-url-invalid');
    expect(() => setRuntimeSync('https://x.y', '  ')).toThrow('sync-key-invalid');
    setRuntimeSync('https://x.y/', ' anon-key ');
    expect(runtimeSync()).toEqual({ url: 'https://x.y', key: 'anon-key' });
    expect(syncUrl()).toBe('https://x.y');
    expect(syncAnonKey()).toBe('anon-key');
    expect(syncConfigured()).toBe(true);
    clearRuntimeSync();
    expect(syncConfigured()).toBe(false);
  });

  it('ignores a tampered stored value', () => {
    localStorage.setItem('pevv-sync-server', JSON.stringify({ url: 'http://evil.example', key: 'k' }));
    expect(runtimeSync()).toBeNull();
    localStorage.setItem('pevv-sync-server', 'not json');
    expect(runtimeSync()).toBeNull();
  });
});

describe('server without the PEVV schema', () => {
  it('recognises 404, PGRST202, PGRST205 and 42P01 only', () => {
    expect(serverNotSetUp({ code: 'PGRST202' }, 404)).toBe(true);
    expect(serverNotSetUp({ code: 'PGRST205' })).toBe(true);
    expect(serverNotSetUp({ code: '42P01' })).toBe(true);
    expect(serverNotSetUp({ message: 'x' }, 404)).toBe(true);
    expect(serverNotSetUp({ code: '23505' }, 409)).toBe(false);
    expect(serverNotSetUp({ message: 'Failed to fetch' }, 0)).toBe(false);
    expect(serverNotSetUp(null, 404)).toBe(false);
  });

  it('pull and push report not-set-up (and push never falls back to a table write)', async () => {
    const calls: string[] = [];
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(`${init?.method ?? 'GET'} ${new URL(url).pathname}`);
      const body = url.includes('/rpc/') ? { code: 'PGRST202', message: 'Could not find the function public.pevv_put' } : { code: 'PGRST205', message: "Could not find the table 'public.pevv_blobs'" };
      return new Response(JSON.stringify(body), { status: 404, headers: { 'content-type': 'application/json' } });
    });
    setRuntimeSync('https://example-ref.supabase.co', 'anon');
    localStorage.setItem('pevv-sync-auth', JSON.stringify({
      access_token: 'a.b.c', refresh_token: 'r', token_type: 'bearer', expires_in: 3600, expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: '00000000-0000-0000-0000-000000000001', email: 'a@b.c' },
    }));
    await useCloudFiles.getState().initFiles();
    expect(useSyncStatus.getState().error).toBe('not-set-up');
    useSyncStatus.setState({ error: null });
    useCloudFiles.getState().writeFile(CLOUD_PATHS[0], '{}');
    await vi.waitFor(() => expect(useSyncStatus.getState().error).toBe('not-set-up'));
    expect(calls.some((c) => c === 'POST /rest/v1/rpc/pevv_put')).toBe(true);
    expect(calls.filter((c) => c.startsWith('POST') || c.startsWith('PATCH') || c.startsWith('PUT')).every((c) => c.includes('/rpc/'))).toBe(true);
  });

  it('has the message in English and Spanish', () => {
    expect(PSTR.en.syncErrNotSetUp).toContain('supabase/bootstrap.sql');
    expect(PSTR.es.syncErrNotSetUp).toContain('supabase/bootstrap.sql');
    expect(PSTR.en.syncErrNotSetUp).toMatch(/anonymous/i);
  });
});
