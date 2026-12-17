/** Attempt limits kept in the database, so a restart does not clear them (docs/IDENTITY.md section 6). */
import type { Db } from './db';
import { ApiError } from './errors';

export interface Policy {
  /** Attempts before anything is refused. */
  free: number;
  /** Fixed window in seconds: once `free` is reached, refused until it ends. Without it: a delay that doubles. */
  window?: number;
}

export const LOGIN_PAIR: Policy = { free: 5 };
export const LOGIN_NAME: Policy = { free: 30, window: 3600 };
export const LOGIN_KNOWN: Policy = { free: 10 };
export const FACTOR: Policy = { free: 5 };
export const USER_CODE: Policy = { free: 10 };
export const RESET_MAIL: Policy = { free: 3, window: 3600 };

const FORGET = 86_400;
interface Limit { fails: number; window_start: number; blocked_until: number }

export class Limits {
  constructor(private readonly db: Db) {}

  /** Refuse if `key` is blocked. */
  check(key: string, now: number): void {
    const r = this.db.get<Limit>('SELECT * FROM limits WHERE key = ?', key);
    if (r && r.blocked_until > now) throw new ApiError(429, 'too-many-attempts', 'too many attempts; try again later', r.blocked_until - now);
  }

  /** Count one attempt. Call [`check`] first. */
  hit(key: string, p: Policy, now: number): void {
    const r = this.db.get<Limit>('SELECT * FROM limits WHERE key = ?', key);
    const stale = !r || (p.window ? now - r.window_start >= p.window : now - r.window_start >= FORGET);
    const fails = stale ? 1 : r.fails + 1;
    // Without a window `window_start` is the last attempt, so a quiet day forgets.
    const start = p.window ? (stale ? now : r.window_start) : now;
    let until = 0;
    if (fails >= p.free) until = p.window ? start + p.window : now + Math.min(3600, 30 * 2 ** Math.min(20, fails - p.free));
    this.db.run('INSERT INTO limits(key, fails, window_start, blocked_until) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET fails = excluded.fails, window_start = excluded.window_start, blocked_until = excluded.blocked_until', key, fails, start, until);
  }

  clear(key: string): void {
    this.db.run('DELETE FROM limits WHERE key = ?', key);
  }

  /** Give one attempt back (a successful sign-in does not use up the name's shared allowance). */
  undo(key: string, p: Policy): void {
    this.db.run('UPDATE limits SET fails = MAX(0, fails - 1), blocked_until = CASE WHEN fails - 1 < ? THEN 0 ELSE blocked_until END WHERE key = ?', p.free, key);
  }

  prune(now: number): void {
    this.db.run('DELETE FROM limits WHERE blocked_until < ? AND window_start < ?', now, now - FORGET);
  }
}

/** Requests per address per minute on the sign-in routes. In memory: a restart forgets it. */
export class AddressLimit {
  private readonly seen = new Map<string, { n: number; start: number }>();
  constructor(private readonly perMinute: number) {}

  take(ip: string, now: number): void {
    const s = this.seen.get(ip);
    if (!s || now - s.start >= 60) {
      if (this.seen.size > 10_000) this.seen.clear();
      this.seen.set(ip, { n: 1, start: now });
      return;
    }
    s.n += 1;
    if (s.n > this.perMinute) throw new ApiError(429, 'too-many-requests', 'too many requests from this address', 60 - (now - s.start));
  }
}
