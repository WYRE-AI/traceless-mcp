/**
 * SSRF guard for customer-supplied Traceless API bases.
 * - https origin only (via validateApiBase)
 * - every resolved address must be public
 * - undici dial-time lookup returns only the vetted pin (DNS-rebinding safe)
 * - cache is size-bounded and TTL-expired
 */
import { promises as dnsPromises, type LookupAddress } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import Address from 'ipaddr.js';
import { validateApiBase } from './credentials.js';
import {
  MAX_VETTED_CACHE_ENTRIES,
  readVettedAddressCache,
  resetVettedAddressCache,
  VETTED_ADDRESS_TTL_MS,
  vettedAddressCacheSize,
  writeVettedAddressCache,
} from './ssrf-cache.js';
import type { VettedAddress } from './ssrf-types.js';
import { CredentialError } from './types.js';

export type { VettedAddress } from './ssrf-types.js';
export {
  MAX_VETTED_CACHE_ENTRIES,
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

/** Resolve, validate, and pin a Traceless API origin for outbound calls. */
export async function validatePublicApiBase(raw: string): Promise<string> {
  const base = validateApiBase(raw);
  const hostname = normalizeHostname(new URL(base).hostname);
  const cached = readVettedAddressCache(hostname);
  if (cached?.length) return base;
  const addresses = await resolveHostname(hostname);
  writeVettedAddressCache(hostname, addresses);
  return base;
}

export function resetPublicAddressCache(): void {
  resetVettedAddressCache();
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

const publicAgent = new Agent({
  connect: {
    lookup: pinnedLookup,
  },
});

/** Upstream fetch that always dials through the pinned publicAgent (undici fetch). */
export function publicFetch(input: string | URL, init?: RequestInit): Promise<Response> {
  return undiciFetch(input, {
    ...(init as object),
    dispatcher: publicAgent,
  }) as unknown as Promise<Response>;
}
