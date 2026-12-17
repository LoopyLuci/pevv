/** An error a client is told about. Messages are fixed text: never a secret, never whether an account exists. */
export class ApiError extends Error {
  constructor(public readonly status: number, public readonly code: string, message: string, public readonly retryAfter?: number) {
    super(message);
    this.name = 'ApiError';
  }
}

export const bad = (message: string, code = 'bad-request') => new ApiError(400, code, message);
export const unauthorized = (message = 'sign in first', code = 'unauthorized') => new ApiError(401, code, message);
export const forbidden = (message: string, code = 'forbidden') => new ApiError(403, code, message);
export const notFound = (what: string) => new ApiError(404, 'not-found', `no such ${what}`);
export const conflict = (message: string, code = 'conflict') => new ApiError(409, code, message);
