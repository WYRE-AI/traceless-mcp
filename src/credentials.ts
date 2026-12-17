import { API_BASE_ENV, ORG_UUID_ENV, SIGNING_SECRET_ENV } from './config.js';
import { CredentialError, type TracelessCredentials } from './types.js';

/** Visible ASCII suitable for HTTP headers (no spaces / control chars). */
const HEADER_SAFE = /^[\x21-\x7e]+$/;

/**
 * RFC 4122 UUID only (versions 1–5, variant 10xx).
 * Rejects opaque tokens so hold/MFA caps cannot be rotated via forged org ids.
 */
const ORG_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const MAX_SECRET_LENGTH = 8192;
export const MAX_ORG_UUID_LENGTH = 36;

/**
 * Validate and normalize the Traceless API base URL.
 * Must be https, no credentials in the URL, no path other than empty or `/`.
 * No default host is ever substituted.
 */
export function validateApiBase(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CredentialError(
      `Traceless API base URL is required (set ${API_BASE_ENV} or send X-Traceless-Api-Base). There is no default host; the production API origin is unconfirmed.`,
    );
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new CredentialError('Traceless API base URL is not a valid absolute URL.');
  }
  if (url.protocol !== 'https:') {
    throw new CredentialError('Traceless API base URL must use https.');
  }
  if (url.username || url.password) {
    throw new CredentialError('Traceless API base URL must not include credentials.');
  }
  if (url.search || url.hash) {
    throw new CredentialError('Traceless API base URL must not include query or fragment.');
  }
  const path = url.pathname === '/' ? '' : url.pathname;
  if (path !== '') {
    throw new CredentialError('Traceless API base URL must be an origin only (no path). Paths are fixed by this sidecar.');
  }
  return url.origin;
}

export function validateOrgUuid(raw: string): string {
  const orgUuid = raw.trim();
  if (!orgUuid) throw new CredentialError('Traceless Organization UUID is required.');
  if (orgUuid.length > MAX_ORG_UUID_LENGTH) {
    throw new CredentialError('Traceless Organization UUID is too long.', { statusCode: 400 });
  }
  if (!ORG_UUID_RE.test(orgUuid)) {
    throw new CredentialError(
      'Traceless Organization UUID must be an RFC 4122 UUID.',
      { statusCode: 400 },
    );
  }
  return orgUuid.toLowerCase();
}

export function validateSigningSecret(raw: string): string {
  const secret = raw.trim();
  if (!secret) throw new CredentialError('Traceless API Signing Secret is required.');
  if (secret.length > MAX_SECRET_LENGTH) throw new CredentialError('Traceless API Signing Secret is too long.');
  if (!HEADER_SAFE.test(secret)) throw new CredentialError('Traceless API Signing Secret contains invalid characters.');
  return secret;
}

/** Shape-check all three credential fields. Messages never include secret values. */
export function validateCredentials(input: {
  orgUuid: string;
  signingSecret: string;
  apiBase: string;
}): TracelessCredentials {
  return {
    orgUuid: validateOrgUuid(input.orgUuid),
    signingSecret: validateSigningSecret(input.signingSecret),
    apiBase: validateApiBase(input.apiBase),
  };
}

/** Build credentials from process env (stdio / AUTH_MODE=env). */
export function credentialsFromEnv(env: NodeJS.ProcessEnv = process.env): TracelessCredentials {
  return validateCredentials({
    orgUuid: env[ORG_UUID_ENV] ?? '',
    signingSecret: env[SIGNING_SECRET_ENV] ?? '',
    apiBase: env[API_BASE_ENV] ?? '',
  });
}
