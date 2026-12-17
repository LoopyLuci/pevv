/** Mail is queued in the database and delivered in the background, so a request never waits for (or reveals) delivery. */
import * as fs from 'node:fs';
import { join } from 'node:path';
import nodemailer from 'nodemailer';
import type { MailConfig } from './config';
import type { Db } from './db';

export interface Message { to: string; subject: string; text: string }
export interface Mailer { send(m: Message): Promise<void> }

export function makeMailer(c: MailConfig): Mailer | null {
  if (c.transport === 'file') {
    const dir = c.dir;
    if (!dir) throw new Error('mail transport "file" needs a folder');
    let n = 0;
    return {
      send: async (m) => {
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(join(dir, `${Date.now()}-${process.pid}-${n++}.eml`), `To: ${m.to}\nSubject: ${m.subject}\n\n${m.text}\n`, { mode: 0o600 });
      },
    };
  }
  if (c.transport === 'smtp') {
    const url = c.url ?? process.env.PEVV_ID_SMTP_URL;
    if (!url || !c.from) throw new Error('mail transport "smtp" needs a URL (PEVV_ID_SMTP_URL) and a from address');
    const t = nodemailer.createTransport(url, { disableFileAccess: true, disableUrlAccess: true });
    return { send: async (m) => { await t.sendMail({ from: c.from, to: m.to, subject: m.subject, text: m.text }); } };
  }
  return null;
}

export class MailQueue {
  private busy: Promise<void> | null = null;
  constructor(private readonly db: Db, private readonly mailer: Mailer, private readonly now: () => number) {}

  add(m: Message): void {
    this.db.run('INSERT INTO mail_queue(recipient, subject, body, next_try) VALUES(?,?,?,?)', m.to, m.subject, m.text, this.now());
    setImmediate(() => void this.drain());
  }

  /** Deliver what is due. A failure waits and is retried at most 5 times. */
  drain(): Promise<void> {
    if (this.busy) return this.busy;
    this.busy = (async () => {
      for (;;) {
        const r = this.db.get<{ id: number; recipient: string; subject: string; body: string; attempts: number }>('SELECT * FROM mail_queue WHERE next_try <= ? ORDER BY id LIMIT 1', this.now());
        if (!r) return;
        try {
          await this.mailer.send({ to: r.recipient, subject: r.subject, text: r.body });
          this.db.run('DELETE FROM mail_queue WHERE id = ?', r.id);
        } catch {
          if (r.attempts >= 4) this.db.run('DELETE FROM mail_queue WHERE id = ?', r.id);
          else this.db.run('UPDATE mail_queue SET attempts = attempts + 1, next_try = ? WHERE id = ?', this.now() + 60 * 2 ** r.attempts, r.id);
        }
      }
    })().catch(() => { /* the database is closing */ }).finally(() => { this.busy = null; });
    return this.busy;
  }
}
