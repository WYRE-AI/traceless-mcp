/**
 * SSRF guard for customer-supplied Traceless API bases.
 * - https origin only (via validateApiBase)
 * - every resolved address must be public
 * - undici dial-time lookup returns only the vetted pin (DNS-rebinding safe)
 * - cache is size-bounded and TTL-expired
 * - DNS lookups are single-flight per hostname; abandoned waiters clean up
 */
import { promises as dnsPromises, type LookupAddress } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import Address from 'ipaddr.js';
import { validateApiBase } from './credentials.js';
import {
  holdVettedAddress,
  MAX_HELD_PIN_ENTRIES,
  MAX_ORG_HELD_PINS,
  MAX_VETTED_CACHE_ENTRIES,
  readFreshVettedAddressCache,
  readVettedAddressCache,
  releaseVettedAddress,
  resetVettedAddressCache,
  VETTED_ADDRESS_TTL_MS,
  vettedAddressCacheSize,
  writeVettedAddressCache,
  type PinHold,
} from './ssrf-cache.js';
import type { VettedAddress } from './ssrf-types.js';
import { CredentialError } from './types.js';

export type { VettedAddress } from './ssrf-types.js';
export type { PinHold } from './ssrf-cache.js';
export {
  holdVettedAddress,
  MAX_HELD_PIN_ENTRIES,
  MAX_ORG_HELD_PINS,
  MAX_VETTED_CACHE_ENTRIES,
  releaseVettedAddress,
  VETTED_ADDRESS_TTL_MS,
  vettedAddressCacheSize,
} from './ssrf-cache.js';

/** Strip IPv6 brackets that WHATWG URL.hostname may include. */
export function normalizeHostname(hostname: string): string {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

export function isUnsafeAddress(address: string): boolean {
  const host = normalizeHostname(address);
  const family = isIP(host);
  if (family !== 4 && family !== 6) return false;
  const parsed = Address.parse(host);
  const unsafeRanges =
    family === 4
      ? ['unspecified', 'broadcast', 'multicast', 'linkLocal', 'loopback', 'carrierGradeNat', 'private', 'reserved']
      : [
          'unspecified',
          'linkLocal',
          'multicast',
          'loopback',
          'uniqueLocal',
          'ipv4Mapped',
          'rfc6145',
          'rfc6052',
          '6to4',
          'teredo',
          'reserved',
        ];
  return unsafeRanges.includes(parsed.range());
}

async function resolveHostname(hostname: string): Promise<VettedAddress[]> {
  const family = isIP(hostname);
  if (family === 4 || family === 6) {
    if (isUnsafeAddress(hostname)) {
      throw new CredentialError(`Refusing to call an unsafe Traceless API host: ${hostname}`);
    }
    return [{ address: hostname, family: family as 4 | 6 }];
  }

  const records = await dnsPromises.lookup(hostname, { all: true, verbatim: true });
  const addresses: VettedAddress[] = records.map((record) => ({
    address: record.address,
    family: record.family as 4 | 6,
  }));
  if (!addresses.length || addresses.some((entry) => isUnsafeAddress(entry.address))) {
    throw new CredentialError(`Refusing to call an unsafe Traceless API host: ${hostname}`);
  }
  return addresses;
}

interface DnsFlight {
  promise: Promise<VettedAddress[]>;
  waiters: number;
  /** Set when every waiter left before settle; result must not populate the cache. */
  abandoned: boolean;
}

const dnsFlights = new Map<string, DnsFlight>();

function abortError(): Error {
  const err = new Error('The Traceless API host lookup was aborted.');
  (err as NodeJS.ErrnoException).code = 'ABORT_ERR';
  return err;
}

/**
 * Single-flight DNS: concurrent validates for one hostname share one lookup.
 * When the last waiter abandons (abort/timeout) before settle, the flight is
 * dropped so a later caller starts a fresh lookup and a late result is ignored.
 */
async function resolveHostnameSingleFlight(hostname: string, signal?: AbortSignal): Promise<VettedAddress[]> {
  const family = isIP(hostname);
  if (family === 4 || family === 6) {
    // Literals skip DNS but still populate the shared cache for hold/dial.
    const addresses = await resolveHostname(hostname);
    writeVettedAddressCache(hostname, addresses);
    return addresses;
  }

  if (signal?.aborted) throw abortError();

  let existing = dnsFlights.get(hostname);
  if (!existing || existing.abandoned) {
    let settle!: (value: VettedAddress[]) => void;
    let fail!: (reason: unknown) => void;
    const promise = new Promise<VettedAddress[]>((resolve, reject) => {
      settle = resolve;
      fail = reject;
    });
    const created: DnsFlight = { promise, waiters: 0, abandoned: false };
    dnsFlights.set(hostname, created);
    existing = created;

    void resolveHostname(hostname).then(
      (addresses) => {
        const current = dnsFlights.get(hostname);
        if (current !== created || created.abandoned) {
          if (current === created) dnsFlights.delete(hostname);
          return;
        }
        writeVettedAddressCache(hostname, addresses);
        dnsFlights.delete(hostname);
        settle(addresses);
      },
      (err: unknown) => {
        const current = dnsFlights.get(hostname);
        if (current === created) dnsFlights.delete(hostname);
        if (!created.abandoned) fail(err);
      },
    );
  }

  const flight = existing;
  flight.waiters += 1;

  try {
    if (signal) {
      if (signal.aborted) throw abortError();
      return await new Promise<VettedAddress[]>((resolve, reject) => {
        const abort = (): void => {
          signal.removeEventListener('abort', abort);
          reject(abortError());
        };
        signal.addEventListener('abort', abort, { once: true });
        flight.promise.then(
          (value) => {
            signal.removeEventListener('abort', abort);
            resolve(value);
          },
          (err: unknown) => {
            signal.removeEventListener('abort', abort);
            reject(err);
          },
        );
      });
    }
    return await flight.promise;
  } finally {
    flight.waiters -= 1;
    // Last waiter left while lookup still pending: drop the flight so a late
    // DNS result cannot populate the cache and a new caller starts fresh.
    if (flight.waiters <= 0 && dnsFlights.get(hostname) === flight) {
      flight.abandoned = true;
      dnsFlights.delete(hostname);
    }
  }
}

/** Test-only: how many hostnames currently have a shared in-flight DNS lookup. */
export function inFlightDnsLookupCountForTests(): number {
  return dnsFlights.size;
}

/** Resolve, validate, and pin a Traceless API origin for outbound calls. */
export async function validatePublicApiBase(raw: string, signal?: AbortSignal): Promise<string> {
  const base = validateApiBase(raw);
  const hostname = normalizeHostname(new URL(base).hostname);
  // Preflight never reuses a held (possibly stale) snapshot — only a fresh TTL cache hit.
  const cached = readFreshVettedAddressCache(hostname);
  if (cached?.length) return base;
  await resolveHostnameSingleFlight(hostname, signal);
  return base;
}

/**
 * Hold the preflight pin through dial/connect. Caller must release in a finally
 * so TTL/eviction cannot drop the pin between validatePublicApiBase and connect.
 * Holds are attributed to orgUuid (per-tenant concurrency cap).
 */
export function holdPublicApiBasePin(apiBase: string, orgUuid: string): PinHold {
  const hostname = normalizeHostname(new URL(apiBase).hostname);
  return holdVettedAddress(hostname, orgUuid);
}

export function releasePublicApiBasePin(hold: PinHold): void {
  releaseVettedAddress(hold);
}

/** True when undici/connect failed because the local SSRF pin was missing. */
export function isLocalPinRefusal(err: unknown): boolean {
  const seen = new Set<unknown>();
  const stack: unknown[] = [err];
  while (stack.length) {
    const cur = stack.pop();
    if (!cur || typeof cur !== 'object' || seen.has(cur)) continue;
    seen.add(cur);
    const e = cur as { code?: unknown; message?: unknown; cause?: unknown; errors?: unknown };
    if (
      e.code === 'ENOTFOUND' &&
      typeof e.message === 'string' &&
      /No vetted public address/i.test(e.message)
    ) {
      return true;
    }
    if (e.cause) stack.push(e.cause);
    if (Array.isArray(e.errors)) {
      for (const nested of e.errors) stack.push(nested);
    }
  }
  return false;
}

export function resetPublicAddressCache(): void {
  resetVettedAddressCache();
  dnsFlights.clear();
}

/**
 * Dial-time lookup used by the undici Agent.
 * undici passes a hostname string (not a URL); returning only the vetted pin
 * prevents DNS rebinding between validatePublicApiBase and connect.
 */
export const pinnedLookup: LookupFunction = (hostname, options, callback) => {
  const host = normalizeHostname(hostname);
  const addresses = readVettedAddressCache(host);

  if (!addresses?.length) {
    const err = Object.assign(new Error(`No vetted public address is available for ${host}`), {
      code: 'ENOTFOUND',
    }) as NodeJS.ErrnoException;
    callback(err, options.all ? ([] as LookupAddress[]) : '', 0);
    return;
  }

  if (options.all) {
    callback(null, addresses);
    return;
  }
  callback(null, addresses[0].address, addresses[0].family);
};

function lookupFromPin(pin: readonly VettedAddress[]): LookupFunction {
  return (hostname, options, callback) => {
    const host = normalizeHostname(hostname);
    if (!pin.length) {
      const err = Object.assign(new Error(`No vetted public address is available for ${host}`), {
        code: 'ENOTFOUND',
      }) as NodeJS.ErrnoException;
      callback(err, options.all ? ([] as LookupAddress[]) : '', 0);
      return;
    }
    if (options.all) {
      callback(null, pin as LookupAddress[]);
      return;
    }
    callback(null, pin[0].address, pin[0].family);
  };
}

const publicAgent = new Agent({
  connect: {
    lookup: pinnedLookup,
  },
});

/**
 * Close a per-request Agent without awaiting an unread body (WYREAI-2259).
 * `Agent.close()` waits for in-flight requests; awaiting it in `publicFetch`'s
 * finally deadlocks when the body is still buffered and unread.
 */
function closeAgentSoon(agent: Agent): void {
  void agent.close().catch(() => undefined);
}

/**
 * Return a Response whose body closes `agent` only after the stream is fully
 * consumed, cancelled, or errors — so dial can return at headers without
 * leaking the Agent.
 */
function responseWithAgentCleanup(res: Response, agent: Agent): Response {
  const body = res.body;
  if (!body) {
    closeAgentSoon(agent);
    return res;
  }

  let closed = false;
  const closeAgent = (): void => {
    if (closed) return;
    closed = true;
    closeAgentSoon(agent);
  };

  const reader = body.getReader();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          closeAgent();
          controller.close();
          return;
        }
        controller.enqueue(value);
      } catch (err) {
        closeAgent();
        controller.error(err);
      }
    },
    cancel(reason) {
      closeAgent();
      return reader.cancel(reason);
    },
  });

  return new Response(stream, {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  });
}

/**
 * Upstream fetch that always dials through a pinned lookup.
 * When `pin` is provided (the hold's address snapshot), a per-request Agent is
 * used so overlapping generations for the same hostname cannot steal each other's dial.
 */
export async function publicFetch(
  input: string | URL,
  init?: RequestInit,
  pin?: readonly VettedAddress[],
): Promise<Response> {
  if (!pin?.length) {
    return undiciFetch(input, {
      ...(init as object),
      dispatcher: publicAgent,
    }) as unknown as Promise<Response>;
  }

  const agent = new Agent({
    connect: {
      lookup: lookupFromPin(pin),
    },
  });
  try {
    const res = (await undiciFetch(input, {
      ...(init as object),
      dispatcher: agent,
    })) as unknown as Response;
    // Do not await agent.close() here — that waits on the unread body (WYREAI-2259).
    return responseWithAgentCleanup(res, agent);
  } catch (err) {
    closeAgentSoon(agent);
    throw err;
  }
}
