/**
 * Binding Transferd peers to the vault's device roster (docs/TRANSPORT.md 4.2, 5.3), pure logic.
 *
 * Each roster entry may carry `node {id, fp}` inside the sealed vault meta. A device publishes its
 * own binding through an ordinary vault write, so it travels over the lanes that already exist
 * (cloud copy, live devices, file) and the others bind it with no re-scan. What crosses to the Rust
 * shell is public: roster ids, names, node ids and key fingerprints, and the list of revoked ids.
 */
import type { DeviceNode, VaultDevice } from '../model';
import { NODE_RELAYS_MAX, asNode } from '../devices';

/** What the window knows about the roster, while the vault is unlocked. */
export interface RosterView {
  devices: VaultDevice[];
  revoked: string[];
  /** This device's roster id. */
  selfId: string;
}

/** One bound roster device, as the shell takes it. */
export interface RosterPayloadDevice { device: string; name: string; nodeId: string; fp: string }
export interface RosterPayload { devices: RosterPayloadDevice[]; revoked: string[] }

/** The part of the shell's status that decides what this device publishes. */
export interface OwnNode { running: boolean; nodeId: string | null; nodeFp: string | null; relays: string[] }

/**
 * The binding to send to the shell: every roster device that carries a valid `node`, is not this
 * device and is not revoked, plus every revoked id (a revoked device is gone from the roster, so the
 * shell finds its peer through the binding it remembers). A node claimed by two entries is sent once.
 */
export function rosterPayload(r: RosterView): RosterPayload {
  const revoked = [...new Set(r.revoked.filter((x) => typeof x === 'string'))];
  const seen = new Set<string>();
  const devices: RosterPayloadDevice[] = [];
  for (const d of r.devices) {
    const node = asNode(d.node);
    if (!node || d.id === r.selfId || revoked.includes(d.id) || seen.has(node.id)) continue;
    seen.add(node.id);
    devices.push({ device: d.id, name: d.name, nodeId: node.id, fp: node.fp });
  }
  return { devices, revoked };
}

/**
 * This device's binding if the roster does not hold it yet (or holds a different one), else null.
 * `via` is `invite` when this device joined by scanning an invite, `roster` for a device that was
 * already in the vault when the transport was switched on (the migration of section 5.3).
 */
export function nodeToPublish(r: RosterView, own: OwnNode, via: DeviceNode['via'], now: number): DeviceNode | null {
  if (!own.running || !own.nodeId || !own.nodeFp) return null;
  const mine = r.devices.find((d) => d.id === r.selfId);
  if (r.revoked.includes(r.selfId)) return null;
  const cur = asNode(mine?.node);
  if (cur && cur.id === own.nodeId && cur.fp === own.nodeFp) return null;
  const relays = own.relays.filter((x) => x.length > 0 && x.length <= 255).slice(0, NODE_RELAYS_MAX);
  return { id: own.nodeId, fp: own.nodeFp, at: now, via, ...(relays.length ? { relays } : {}) };
}

/** Roster devices that have a node, and how many peers the shell has bound to one: "Direct link: 2 of 3". */
export function linkSummary(r: RosterView, boundDeviceIds: string[]): { total: number; linked: number } {
  const others = r.devices.filter((d) => d.id !== r.selfId && !r.revoked.includes(d.id));
  return { total: others.length, linked: others.filter((d) => boundDeviceIds.includes(d.id)).length };
}
