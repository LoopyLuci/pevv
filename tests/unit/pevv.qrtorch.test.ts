import { describe, expect, it } from 'vitest';
import { torchSupported } from '../../src/pevv/ui/QrShare';

const track = (caps: unknown): MediaStreamTrack => ({ getCapabilities: () => caps }) as unknown as MediaStreamTrack;

describe('torchSupported', () => {
  it('is true only when the track reports a torch', () => {
    expect(torchSupported(track({ torch: true }))).toBe(true);
    expect(torchSupported(track({ torch: false }))).toBe(false);
    expect(torchSupported(track({ focusMode: ['continuous'] }))).toBe(false);
  });

  it('is false without a track or without getCapabilities, and when it throws', () => {
    expect(torchSupported(undefined)).toBe(false);
    expect(torchSupported({} as unknown as MediaStreamTrack)).toBe(false);
    expect(torchSupported({ getCapabilities: () => { throw new Error('x'); } } as unknown as MediaStreamTrack)).toBe(false);
  });
});
