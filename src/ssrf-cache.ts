import type { VettedAddress } from './ssrf-types.js';

interface CacheEntry {
  addresses: VettedAddress[];
  expiresAt: number;
}

/** Max distinct hostnames retained in the pin cache. */
export const MAX_VETTED_CACHE_ENTRIES = 256;

/** How long a vetted pin remains usable before re-resolution. */
export const VETTED_ADDRESS_TTL_MS = 60_000;

const vettedAddresses = new Map<string, CacheEntry>();

export function readVettedAddressCache(hostname: string): VettedAddress[] | undefined {
  const entry = vettedAddresses.get(hostname);
  if (!entry) return undefined;
  if (Date.now() >= entry.expiresAt) {
    vettedAddresses.delete(hostname);
    return undefined;
  }
  // Refresh LRU order.
  vettedAddresses.delete(hostname);
  vettedAddresses.set(hostname, entry);
  return entry.addresses;
}

export function writeVettedAddressCache(hostname: string, addresses: VettedAddress[]): void {
  if (vettedAddresses.has(hostname)) vettedAddresses.delete(hostname);
  while (vettedAddresses.size >= MAX_VETTED_CACHE_ENTRIES) {
    const oldest = vettedAddresses.keys().next().value;
    if (oldest === undefined) break;
    vettedAddresses.delete(oldest);
  }
  vettedAddresses.set(hostname, {
    addresses,
    expiresAt: Date.now() + VETTED_ADDRESS_TTL_MS,
  });
}

export function resetVettedAddressCache(): void {
  vettedAddresses.clear();
}

export function vettedAddressCacheSize(): number {
  return vettedAddresses.size;
}
