import { describe, expect, it } from 'vitest';
import { linkSummary, nodeToPublish, rosterPayload, type RosterView } from '@/pevv/desktop/transferd-roster';
import { asNode, mergeDevices, sameRoster } from '@/pevv/devices';
import type { DeviceNode, VaultDevice } from '@/pevv/model';

const hex = (c: string): string => c.repeat(64);
const node = (id: string, at = 1): DeviceNode => ({ id: hex(id), fp: hex('f'), at, via: 'roster' });
const dev = (id: string, n?: DeviceNode): VaultDevice => ({ id, name: `Name ${id}`, kind: 'desktop', agent: 'PEVV', added: 1, seen: 1, ...(n ? { node: n } : {}) });
const view = (devices: VaultDevice[], revoked: string[] = []): RosterView => ({ devices, revoked, selfId: 'me' });

describe('node binding in the roster entry', () => {
  it('accepts a well-formed node and drops anything malformed', () => {
    expect(asNode(node('a'))?.id).toBe(hex('a'));
    expect(asNode({ id: 'short', fp: hex('f') })).toBeUndefined();
    expect(asNode({ id: hex('a') })).toBeUndefined();
    expect(asNode(null)).toBeUndefined();
    const many = asNode({ ...node('a'), relays: ['a:1', 'b:2', 'c:3', 'd:4', 'e:5', '', 7] });
    expect(many?.relays).toEqual(['a:1', 'b:2', 'c:3', 'd:4']);
  });

  it('a device list without nodes (an older client) keeps working', () => {
    const merged = mergeDevices([dev('aaaaaaaa')], [dev('bbbbbbbb')]);
    expect(merged.map((d) => d.id).sort()).toEqual(['aaaaaaaa', 'bbbbbbbb']);
    expect(merged.every((d) => d.node === undefined)).toBe(true);
  });

  it('merging keeps the later node and never lets a missing one erase a present one', () => {
    const merged = mergeDevices([dev('aaaaaaaa', node('1', 5))], [dev('aaaaaaaa', node('2', 9))]);
    expect(merged[0]!.node?.id).toBe(hex('2'));
    const kept = mergeDevices([dev('aaaaaaaa', node('1', 5))], [dev('aaaaaaaa')]);
    expect(kept[0]!.node?.id).toBe(hex('1'));
  });

  it('a changed node makes the roster differ, so it is written and travels', () => {
    const a = { devices: [dev('a')], revokedDevices: [] };
    const b = { devices: [dev('a', node('1'))], revokedDevices: [] };
    expect(sameRoster(a, b)).toBe(false);
    expect(sameRoster(b, { devices: [dev('a', node('1'))], revokedDevices: [] })).toBe(true);
  });
});

describe('what the shell is told', () => {
  it('lists bound devices other than this one, and every revoked id', () => {
    const p = rosterPayload(view([dev('me', node('1')), dev('a', node('2')), dev('b'), dev('c', node('3'))], ['c', 'old']));
    expect(p.devices).toEqual([{ device: 'a', name: 'Name a', nodeId: hex('2'), fp: hex('f') }]);
    expect(p.revoked).toEqual(['c', 'old']);
  });

  it('sends a node claimed by two entries only once', () => {
    const p = rosterPayload(view([dev('a', node('2')), dev('b', node('2'))]));
    expect(p.devices).toHaveLength(1);
    expect(p.devices[0]!.device).toBe('a');
  });

  it('carries only public identifiers', () => {
    const json = JSON.stringify(rosterPayload(view([dev('a', node('2'))])));
    expect(Object.keys(JSON.parse(json).devices[0]).sort()).toEqual(['device', 'fp', 'name', 'nodeId']);
  });
});

describe('publishing this device node (migration with no re-scan)', () => {
  const own = { running: true, nodeId: hex('9'), nodeFp: hex('8'), relays: ['relay.example:1'] };
  it('publishes when the roster has none, with the way it was made and its relays', () => {
    const n = nodeToPublish(view([dev('me')]), own, 'roster', 100);
    expect(n).toEqual({ id: hex('9'), fp: hex('8'), at: 100, via: 'roster', relays: ['relay.example:1'] });
    expect(nodeToPublish(view([dev('me')]), own, 'invite', 100)?.via).toBe('invite');
  });
  it('publishes again when the key changed, not when it is the same', () => {
    expect(nodeToPublish(view([dev('me', { id: hex('9'), fp: hex('8'), at: 1, via: 'roster' })]), own, 'roster', 2)).toBeNull();
    expect(nodeToPublish(view([dev('me', node('1'))]), own, 'roster', 2)).not.toBeNull();
  });
  it('does nothing when the transport is off, has no identity yet or this device was revoked', () => {
    expect(nodeToPublish(view([dev('me')]), { ...own, running: false }, 'roster', 1)).toBeNull();
    expect(nodeToPublish(view([dev('me')]), { ...own, nodeFp: null }, 'roster', 1)).toBeNull();
    expect(nodeToPublish(view([dev('me')], ['me']), own, 'roster', 1)).toBeNull();
  });
});

describe('direct link summary', () => {
  it('counts the other live devices that have a bound peer', () => {
    const r = view([dev('me'), dev('a'), dev('b'), dev('c')], ['c']);
    expect(linkSummary(r, ['a'])).toEqual({ total: 2, linked: 1 });
  });
});
