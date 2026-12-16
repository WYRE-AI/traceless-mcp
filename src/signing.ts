/**
 * Traceless API request signing — intentionally isolated.
 *
 * Public sources (OpenAPI PDF v1.3, Rewst, Rallied) document Organization UUID
 * + API Signing Secret credentials and note "internal signature validation" on
 * at least one route, but do **not** publish the HMAC canonical string, header
 * names, or securitySchemes. This module must not invent an algorithm.
 *
 * Until OpenAPI securitySchemes is readable or an in-lab account establishes
 * the algorithm, every call throws SigningNotConfiguredError.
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

export class SigningNotConfiguredError extends Error {
  constructor(
    message = 'Traceless request signing is not implemented: public docs do not publish the HMAC canonical string or signature header names. Upstream calls cannot be signed until OpenAPI securitySchemes (or an in-lab account) establishes the algorithm. See WYREAI-1798 blockers.',
  ) {
    super(message);
    this.name = 'SigningNotConfiguredError';
  }
}

type SignImpl = (input: SignRequestInput) => SignedHeaders;

const unimplemented: SignImpl = () => {
  throw new SigningNotConfiguredError();
};

let impl: SignImpl = unimplemented;

/**
 * Sign an outbound Traceless API request.
 *
 * @throws {SigningNotConfiguredError} until a verified algorithm is wired here
 *   (or a test override is installed via `__setSignRequestForTests`).
 */
export function signRequest(input: SignRequestInput): SignedHeaders {
  return impl(input);
}

/** Test-only: replace the signing implementation. Pass null to restore the unimplemented default. */
export function __setSignRequestForTests(next: SignImpl | null): void {
  impl = next ?? unimplemented;
}
