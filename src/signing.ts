/**
 * Traceless API request signing.
 *
 * Traceless API v1.3 (OpenAPI / assets.traceless.io PDF) documents request
 * signature validation only on `POST /api/v1/flag_secrets`, with the note that
 * the route is "Not currently active after shifting to an ML worker queue."
 * The endpoints this sidecar calls (`/api/v1/mfa/...`, `/api/v1/trace/...`,
 * `/api/v1/password/...`) do not document a signing scheme, HMAC canonical
 * string, signature headers, or OpenAPI `securitySchemes`.
 *
 * Therefore `signRequest` is intentionally a no-op for this connector: it does
 * not invent an algorithm for routes that do not require one.
 */

export interface SignRequestInput {
  method: string;
  /** Absolute request URL (origin + path + query). */
  url: string;
  /** Raw request body bytes, or empty string when there is no body. */
  body: string;
  signingSecret: string;
}

/** Headers to merge onto the upstream request after signing. */
export type SignedHeaders = Record<string, string>;

/**
 * @deprecated Retained for error-classifier compatibility. Published v1.3 docs
 * do not require signing on the endpoints this sidecar calls, so the default
 * implementation no longer throws.
 */
export class SigningNotConfiguredError extends Error {
  constructor(
    message = 'Traceless request signing is not configured for this connector.',
  ) {
    super(message);
    this.name = 'SigningNotConfiguredError';
  }
}

type SignImpl = (input: SignRequestInput) => SignedHeaders;

/** Default: no signature headers (v1.3 docs do not require them for our routes). */
const noopSign: SignImpl = (_input) => ({});

let impl: SignImpl = noopSign;

/**
 * Produce any signature headers for an outbound Traceless API request.
 *
 * Default implementation returns `{}` — see module docs for the v1.3 scope.
 * Tests may install an override via `__setSignRequestForTests`.
 */
export function signRequest(input: SignRequestInput): SignedHeaders {
  return impl(input);
}

/** Test-only: replace the signing implementation. Pass null to restore the no-op default. */
export function __setSignRequestForTests(next: SignImpl | null): void {
  impl = next ?? noopSign;
}
