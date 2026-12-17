/**
 * The only path to the Traceless API.
 * - HTTPS origin comes from required credentials (TRACELESS_API_BASE / header); no default host.
 * - Request signing is isolated in signing.ts (no-op for routes this sidecar calls).
 * - redirect: "manual"; every 3xx is an error.
 * - Paths are fixed templates under /api/v1; dynamic segments are validated + encoded.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import {
  API_BASE_ENV,
  isGatewayMode,
  maxUpstreamBytes,
  ORG_UUID_ENV,
  requestTimeoutMs,
  SIGNING_SECRET_ENV,
} from './config.js';
import { credentialsFromEnv } from './credentials.js';
import { signRequest, SigningNotConfiguredError } from './signing.js';
import { ArgumentError, CredentialError, TracelessApiError, type TracelessCredentials } from './types.js';
import {
  holdPublicApiBasePin,
  isLocalPinRefusal,
  publicFetch,
  releasePublicApiBasePin,
  validatePublicApiBase,
  type PinHold,
} from './ssrf.js';
import { VERSION } from './version.js';

const credentialStore = new AsyncLocalStorage<TracelessCredentials>();
const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with per-request credentials (gateway mode). */
export function runWithCredentials<T>(creds: TracelessCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** The per-request signing secret in scope, if any. Used by the logger to redact it. */
export function scopedSigningSecret(): string | undefined {
  return credentialStore.getStore()?.signingSecret.trim() || undefined;
}

/** Per-request credentials if in scope; otherwise env, except in gateway mode. */
export function resolveCredentials(): TracelessCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError(
      'No Traceless credentials on this request. Gateway mode requires X-Traceless-Org-Uuid, X-Traceless-Signing-Secret, and X-Traceless-Api-Base.',
    );
  }
  try {
    return credentialsFromEnv();
  } catch (err) {
    if (err instanceof CredentialError) throw err;
    throw new CredentialError(
      `No Traceless credentials configured. Set ${ORG_UUID_ENV}, ${SIGNING_SECRET_ENV}, and ${API_BASE_ENV}.`,
    );
  }
}

/** Runs fn with the MCP request's cancellation signal. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

export interface TracelessRequest {
  method: 'GET' | 'POST';
  /** Path beginning with /api/v1/… with dynamic segments already validated and encoded. */
  path: string;
  body?: unknown;
}

/** Build and check an absolute URL against the credential origin. */
export function buildUrl(apiBase: string, path: string): URL {
  if (!path.startsWith('/api/v1/')) {
    throw new ArgumentError('Refusing to call a path outside the Traceless /api/v1 surface.');
  }
  const url = new URL(path, apiBase.endsWith('/') ? apiBase : `${apiBase}/`);
  if (url.origin !== apiBase || url.pathname !== path) {
    throw new ArgumentError('Refusing to call a path outside the configured Traceless API origin.');
  }
  return url;
}

/** Encode a path segment after validating it is a non-empty safe token. */
export function encodePathSegment(value: string, label: string): string {
  const trimmed = value.trim();
  if (!trimmed) throw new ArgumentError(`${label} is required.`);
  if (!/^[\w.@+-]+$/i.test(trimmed) && !/^[0-9a-fA-F-]{8,128}$/.test(trimmed)) {
    // Allow UUID-like and opaque transaction ids; reject path traversal / separators.
    if (/[\/?#\\\s]/.test(trimmed) || trimmed.includes('..')) {
      throw new ArgumentError(`${label} contains invalid path characters.`);
    }
  }
  if (trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('..')) {
    throw new ArgumentError(`${label} contains invalid path characters.`);
  }
  return encodeURIComponent(trimmed);
}

async function readBody(res: Response): Promise<string> {
  const max = maxUpstreamBytes();
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      reader.cancel().catch(() => undefined);
      throw new TracelessApiError(`Traceless response exceeded ${max} bytes.`, res.status);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

/**
 * Perform a signed Traceless API call. Signing currently throws until the
 * algorithm is established; callers surface that as a clear tool error.
 */
function unreachableError(preDispatch: boolean): TracelessApiError {
  return new TracelessApiError('The Traceless API request timed out or was unreachable.', undefined, {
    preDispatch,
  });
}

/** Race a promise against an AbortSignal so DNS validation shares the request timeout. */
async function withAbortSignal<T>(
  signal: AbortSignal,
  work: Promise<T>,
  preDispatch: boolean,
): Promise<T> {
  if (signal.aborted) {
    // Observe work so a late DNS/validation rejection cannot become unhandled.
    work.catch(() => undefined);
    throw unreachableError(preDispatch);
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(unreachableError(preDispatch));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

export async function tracelessRequest(req: TracelessRequest): Promise<unknown> {
  const creds = resolveCredentials();
  const signal = requestSignal();

  // DNS validation runs before signing and must share the same timeout as fetch,
  // otherwise an MFA in-flight reservation can be held indefinitely on a hung lookup.
  // Failures here are pre-dispatch (request not sent) so MFA lockout releases them.
  let apiBase: string;
  try {
    // Pass the same signal into validate so abandoned DNS single-flights clean up.
    apiBase = await withAbortSignal(signal, validatePublicApiBase(creds.apiBase, signal), true);
  } catch (err) {
    if (err instanceof TracelessApiError) {
      if (!err.preDispatch) {
        throw new TracelessApiError(err.message, err.status, { preDispatch: true });
      }
      throw err;
    }
    if (err instanceof CredentialError || err instanceof ArgumentError) throw err;
    throw unreachableError(true);
  }

  // Hold the preflight pin through connect so TTL/LRU cannot drop it mid-request.
  // Hold miss / per-org hold cap throw preDispatch TracelessApiError (no MFA burn).
  let pinHold: PinHold;
  try {
    pinHold = holdPublicApiBasePin(apiBase, creds.orgUuid);
  } catch (err) {
    if (err instanceof TracelessApiError) {
      if (!err.preDispatch) {
        throw new TracelessApiError(err.message, err.status, { preDispatch: true });
      }
      throw err;
    }
    throw unreachableError(true);
  }
  try {
    const url = buildUrl(apiBase, req.path);
    const bodyText = req.body === undefined ? '' : JSON.stringify(req.body);

    let signedHeaders: Record<string, string>;
    try {
      signedHeaders = signRequest({
        method: req.method,
        url: url.toString(),
        body: bodyText,
        signingSecret: creds.signingSecret,
      });
    } catch (err) {
      if (err instanceof SigningNotConfiguredError) throw err;
      throw new TracelessApiError('Failed to sign the Traceless API request.', undefined, { preDispatch: true });
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': `traceless-mcp/${VERSION}`,
      ...signedHeaders,
    };
    if (bodyText) headers['Content-Type'] = 'application/json';

    // After publicFetch is invoked, abort/timeout counts toward MFA lockout —
    // except a definite local pin/connect refusal (request never left the host).
    let res: Response;
    try {
      res = await publicFetch(
        url,
        {
          method: req.method,
          headers,
          body: bodyText || undefined,
          redirect: 'manual',
          signal,
        },
        pinHold.addresses,
      );
    } catch (err) {
      if (err instanceof TracelessApiError) throw err;
      if (isLocalPinRefusal(err)) {
        throw new TracelessApiError(
          'The Traceless API host pin is unavailable; the request was not sent.',
          undefined,
          { preDispatch: true },
        );
      }
      throw unreachableError(false);
    }

    if (res.status >= 300 && res.status < 400) {
      const redirectStatus = res.status;
      try {
        await res.body?.cancel();
      } catch {
        // Body may already be errored; still report the redirect status.
      }
      throw new TracelessApiError(`Traceless API returned unexpected redirect (${redirectStatus}).`, redirectStatus);
    }

    let text: string;
    try {
      text = await readBody(res);
    } catch (err) {
      if (err instanceof TracelessApiError) throw err;
      throw new TracelessApiError('Failed to read the Traceless API response.', res.status);
    }
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        throw new TracelessApiError('Traceless API returned a non-JSON body.', res.status);
      }
    }

    if (res.status === 401 || res.status === 403) {
      throw new TracelessApiError('Traceless API rejected the credentials.', res.status);
    }
    if (!res.ok) {
      const vendorMessage =
        parsed && typeof parsed === 'object' && parsed !== null && 'message' in parsed && typeof (parsed as { message: unknown }).message === 'string'
          ? (parsed as { message: string }).message
          : undefined;
      const message = vendorMessage
        ? `${vendorMessage} (HTTP ${res.status})`
        : `Traceless API error (${res.status}).`;
      throw new TracelessApiError(message, res.status);
    }

    return parsed ?? {};
  } finally {
    releasePublicApiBasePin(pinHold);
  }
}

/** Convenience wrappers used by tools. */
export function mfaPoll(orgUuid: string, transactionId: string): Promise<unknown> {
  const org = encodePathSegment(orgUuid, 'org_uuid');
  const tx = encodePathSegment(transactionId, 'transaction_id');
  return tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${org}/poll/${tx}` });
}

export function mfaSend(orgUuid: string, body: Record<string, unknown>): Promise<unknown> {
  const org = encodePathSegment(orgUuid, 'org_uuid');
  return tracelessRequest({ method: 'POST', path: `/api/v1/mfa/${org}`, body });
}

export function mfaComplete(orgUuid: string, transactionId: string, body: Record<string, unknown>): Promise<unknown> {
  const org = encodePathSegment(orgUuid, 'org_uuid');
  const tx = encodePathSegment(transactionId, 'transaction_id');
  return tracelessRequest({ method: 'POST', path: `/api/v1/mfa/${org}/complete/${tx}`, body });
}

export function traceStart(orgUuid: string, body: Record<string, unknown>): Promise<unknown> {
  const org = encodePathSegment(orgUuid, 'org_uuid');
  return tracelessRequest({ method: 'POST', path: `/api/v1/trace/${org}`, body });
}

export function passwordGenerate(orgUuid: string, body: Record<string, unknown>): Promise<unknown> {
  const org = encodePathSegment(orgUuid, 'org_uuid');
  return tracelessRequest({ method: 'POST', path: `/api/v1/password/${org}`, body });
}
