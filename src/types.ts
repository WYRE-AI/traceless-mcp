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
export class CredentialError extends Error {
  /**
   * Preferred HTTP status when surfaced on the gateway path.
   * Invalid org UUID shape uses 400 (pre-dispatch client error).
   */
  readonly statusCode?: number;

  constructor(message: string, options?: { statusCode?: number }) {
    super(message);
    this.statusCode = options?.statusCode;
  }
}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response. */
export class TracelessApiError extends Error {
  /**
   * True when the failure happened before the outbound request was sent
   * (DNS/SSRF validation, signing, credentials). MFA lockout releases these.
   * Post-dispatch aborts/timeouts leave this false and count as failures.
   */
  readonly preDispatch: boolean;

  constructor(
    message: string,
    readonly status?: number,
    options?: { preDispatch?: boolean },
  ) {
    super(message);
    this.preDispatch = options?.preDispatch === true;
  }
}

/**
 * MFA complete body/status that is not an explicit vendor success.
 * Counts toward MFA lockout (post-dispatch).
 */
export class MfaPinRejectedError extends TracelessApiError {
  readonly pinRejection = true as const;

  constructor(message: string, status?: number) {
    super(message, status, { preDispatch: false });
  }
}
