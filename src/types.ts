/**
 * Per-request (gateway) or process (env) credentials for the Traceless API.
 * The production API host is unconfirmed; apiBase is required with no default.
 */
export interface TracelessCredentials {
  /** Organization UUID (API Endpoint UUID from Traceless Settings → API Credentials). */
  orgUuid: string;
  /** API Signing Secret. Never logged. */
  signingSecret: string;
  /**
   * Absolute HTTPS origin for the Traceless API (e.g. https://example.traceless.io).
   * Required; there is no compiled-in default. Production host is still unconfirmed.
   */
  apiBase: string;
}

/** Caller-supplied arguments failed validation. Never reaches Traceless. */
export class ArgumentError extends Error {}

/** Credentials missing or malformed. Messages never contain secrets. */
export class CredentialError extends Error {}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response. */
export class TracelessApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}
