/** Domain error carrying an HTTP status; rendered as RFC 9457 problem+json by the API. */
export class OpsError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'OpsError';
    this.status = status;
    this.code = code;
  }
}

export const notFound = (what: string): OpsError =>
  new OpsError(404, 'not_found', `${what} not found`);
export const conflict = (msg: string): OpsError => new OpsError(409, 'conflict', msg);
export const forbidden = (msg: string): OpsError => new OpsError(403, 'forbidden', msg);
export const badRequest = (msg: string): OpsError => new OpsError(400, 'bad_request', msg);
