/** The account pages: an effect that loads on arrival must load once, not on every render. */
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Device } from '../../src/pevv/id/ui/Approve';
import { api } from '../../src/pevv/id/ui/kit';
import { acceptable, Reset } from '../../src/pevv/id/ui/SignIn';

beforeAll(() => { (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true; });
afterEach(() => { vi.restoreAllMocks(); document.body.replaceChildren(); history.replaceState(null, '', '/'); });

async function show(element: ReturnType<typeof createElement>): Promise<HTMLElement> {
  const host = document.body.appendChild(document.createElement('div'));
  const root = createRoot(host);
  await act(async () => { root.render(element); });
  // Enough turns for a loop to show itself.
  for (let i = 0; i < 10; i++) await act(async () => { await new Promise((r) => setTimeout(r, 0)); });
  return host;
}

describe('PEVV ID pages', () => {
  it('refuses a short, common or mistyped new password', () => {
    expect(acceptable('elevenchars', 'elevenchars')).toBe(false);
    expect(acceptable('password1234', 'password1234')).toBe(false);
    expect(acceptable('a made up passphrase', 'another one')).toBe(false);
    expect(acceptable('a made up passphrase', 'a made up passphrase')).toBe(true);
  });

  it('asks about a reset link once and takes the token out of the address', async () => {
    const info = vi.spyOn(api, 'recoveryInfo').mockImplementation(async () => ({ name: 'alice', needsFactor: false, factors: { totp: false, passkeys: 0, recoveryLeft: 0 } }));
    history.replaceState(null, '', '/reset#made-up-token');
    const host = await show(createElement(Reset));
    expect(info).toHaveBeenCalledTimes(1);
    expect(info).toHaveBeenCalledWith('made-up-token');
    expect(location.hash).toBe('');
    expect(host.textContent).toContain('alice');
  });

  it('asks about a pending device once', async () => {
    const pending = vi.spyOn(api, 'pendingDevice').mockImplementation(async () => ({ name: 'laptop', audience: 'https://git.example.test', scopes: ['repo:read'], fingerprint: 'ab', ip: '::1', ageSeconds: 3 }) as Awaited<ReturnType<typeof api.pendingDevice>>);
    history.replaceState(null, '', '/device?request=r1');
    const host = await show(createElement(Device));
    expect(pending).toHaveBeenCalledTimes(1);
    expect(host.textContent).toContain('laptop');
  });
});
