/** Requests to a PEVV ID server, and its error shape. */

export class IdError extends Error {
  constructor(public readonly status: number, public readonly code: string, message: string, public readonly retryAfter?: number) {
    super(message);
    this.name = 'IdError';
  }
}

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** Read a reply as JSON; a refusal becomes an [`IdError`]. */
export async function readReply<T>(r: Response): Promise<T> {
  let body: Record<string, unknown> = {};
  try {
    body = (await r.json()) as Record<string, unknown>;
  } catch {
    if (r.ok) throw new IdError(r.status, 'bad-reply', 'the server did not answer with JSON');
  }
  if (!r.ok) {
    const retry = Number(r.headers.get('retry-after') ?? '');
    throw new IdError(r.status, String(body.error ?? 'error'), String(body.message ?? body.error_description ?? `the server answered ${r.status}`), retry > 0 ? retry : undefined);
  }
  return body as T;
}

/** An issuer must be `https`, or plain HTTP to this machine. Returned without a trailing slash. */
export function normalIssuer(url: string): string {
  const u = new URL(url);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new IdError(0, 'insecure', 'a PEVV ID server is reached over https (plain http only on this machine)');
  if (u.username || u.password || u.search || u.hash) throw new IdError(0, 'bad-issuer', 'that is not a server address');
  return `${u.origin}${u.pathname.replace(/\/+$/, '')}`;
}
