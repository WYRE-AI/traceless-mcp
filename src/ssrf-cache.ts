import type { VettedAddress } from './ssrf-types.js';

interface CacheEntry {
  addresses: VettedAddress[];
  expiresAt: number;
  /** In-flight request holds; held pins survive TTL and eviction until released. */
  holds: number;
}

/** Max distinct hostnames retained in the pin cache. */
export const MAX_VETTED_CACHE_ENTRIES = 256;

/** How long a vetted pin remains usable before re-resolution (when not held). */
export const VETTED_ADDRESS_TTL_MS = 60_000;

const vettedAddresses = new Map<string, CacheEntry>();

export function readVettedAddressCache(hostname: string): VettedAddress[] | undefined {
  const entry = vettedAddresses.get(hostname);
  if (!entry) return undefined;
  // Held pins stay available through connect even if the wall-clock TTL elapsed.
  if (Date.now() >= entry.expiresAt && entry.holds <= 0) {
    vettedAddresses.delete(hostname);
    return undefined;
  }
  // Refresh LRU order.
  vettedAddresses.delete(hostname);
  vettedAddresses.set(hostname, entry);
  return entry.addresses;
}

export function writeVettedAddressCache(hostname: string, addresses: VettedAddress[]): void {
  const existing = vettedAddresses.get(hostname);
  const holds = existing?.holds ?? 0;
  if (existing) vettedAddresses.delete(hostname);
  while (vettedAddresses.size >= MAX_VETTED_CACHE_ENTRIES) {
    let victim: string | undefined;
    for (const [candidate, entry] of vettedAddresses) {
      if (entry.holds > 0) continue;
      victim = candidate;
      break;
    }
    if (victim === undefined) break;
    vettedAddresses.delete(victim);
  }
  if (!vettedAddresses.has(hostname) && vettedAddresses.size >= MAX_VETTED_CACHE_ENTRIES) {
    // All remaining entries are held; refuse to drop an in-flight pin.
    throw new Error('Vetted address cache is at capacity with in-flight pin holds.');
  }
  vettedAddresses.set(hostname, {
    addresses,
    expiresAt: Date.now() + VETTED_ADDRESS_TTL_MS,
    holds,
  });
}

/**
 * Hold a pin for the duration of an outbound request so dial-time lookup cannot
 * lose it to TTL expiry or LRU eviction between preflight and connect.
 */
export function holdVettedAddress(hostname: string): void {
  const entry = vettedAddresses.get(hostname);
  if (!entry) {
    throw new Error(`Cannot hold vetted address: no pin for ${hostname}`);
  }
  entry.holds += 1;
  entry.expiresAt = Date.now() + VETTED_ADDRESS_TTL_MS;
  vettedAddresses.delete(hostname);
  vettedAddresses.set(hostname, entry);
}

export function releaseVettedAddress(hostname: string): void {
  const entry = vettedAddresses.get(hostname);
  if (!entry) return;
  entry.holds = Math.max(0, entry.holds - 1);
  vettedAddresses.delete(hostname);
  vettedAddresses.set(hostname, entry);
}

/** Test-only: inspect hold count. */
export function vettedAddressHoldCountForTests(hostname: string): number {
  return vettedAddresses.get(hostname)?.holds ?? 0;
}

export function resetVettedAddressCache(): void {
  vettedAddresses.clear();
}

export function vettedAddressCacheSize(): number {
  return vettedAddresses.size;
}
