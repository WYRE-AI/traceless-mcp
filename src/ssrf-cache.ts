import type { VettedAddress } from './ssrf-types.js';
import { TracelessApiError } from './types.js';

interface CacheEntry {
  addresses: VettedAddress[];
  expiresAt: number;
}

interface HeldGeneration {
  readonly id: number;
  addresses: VettedAddress[];
  /** Freshness deadline copied from the shared cache at hold time. */
  expiresAt: number;
  /** Concurrent in-flight holds on this generation. */
  holds: number;
}

/** Max distinct hostnames retained in the shared (evictable) pin cache. */
export const MAX_VETTED_CACHE_ENTRIES = 256;

/**
 * Max concurrent held-pin generations across all hostnames. Separate from the
 * shared cache so in-flight pins never block eviction of vetted entries.
 */
export const MAX_HELD_PIN_ENTRIES = 256;

/**
 * Max concurrent pin holds attributed to one org across all tools.
 * Over-cap fails that tenant only (pre-dispatch); other tenants keep validating.
 */
export const MAX_ORG_HELD_PINS = 32;

/** How long a vetted pin remains usable before re-resolution. */
export const VETTED_ADDRESS_TTL_MS = 60_000;

/** Opaque hold handle; release with the same object. Dial uses `addresses`. */
export interface PinHold {
  readonly hostname: string;
  readonly orgUuid: string;
  readonly addresses: readonly VettedAddress[];
  readonly expiresAt: number;
  readonly generationId: number;
}

const vettedAddresses = new Map<string, CacheEntry>();
/** Per-hostname generations so a fresh pin can coexist with an older in-flight hold. */
const heldPins = new Map<string, HeldGeneration[]>();
/** Concurrent hold count per normalised org UUID. */
const orgHoldCounts = new Map<string, number>();
let nextGenerationId = 1;

function orgKey(orgUuid: string): string {
  return orgUuid.trim().toLowerCase();
}

function pinMissingError(hostname: string): TracelessApiError {
  return new TracelessApiError(
    `Cannot hold vetted address: no pin for ${hostname}`,
    undefined,
    { preDispatch: true },
  );
}

function orgHoldCapError(): TracelessApiError {
  return new TracelessApiError(
    'Too many concurrent outbound Traceless API pin holds for this organization. Retry later.',
    undefined,
    { preDispatch: true },
  );
}

function heldMapFullError(): TracelessApiError {
  return new TracelessApiError(
    'Outbound Traceless API pin hold map is at capacity. Retry later.',
    undefined,
    { preDispatch: true },
  );
}

function addressesEqual(a: VettedAddress[], b: VettedAddress[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i].address !== b[i].address || a[i].family !== b[i].family) return false;
  }
  return true;
}

function heldGenerationCount(): number {
  let n = 0;
  for (const gens of heldPins.values()) n += gens.length;
  return n;
}

/** Fresh shared-cache entry only (never held). Expired entries are deleted. */
export function readFreshVettedAddressCache(hostname: string): VettedAddress[] | undefined {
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

/**
 * Dial-time read: prefer any in-flight held generation (may be past wall-clock TTL),
 * else a fresh shared-cache entry. Preflight must use {@link readFreshVettedAddressCache}.
 */
export function readVettedAddressCache(hostname: string): VettedAddress[] | undefined {
  const gens = heldPins.get(hostname);
  if (gens?.length) {
    // Prefer a still-fresh generation; otherwise any in-flight hold (caller finishes with its pin).
    const now = Date.now();
    const fresh = gens.find((g) => g.holds > 0 && g.expiresAt > now);
    const active = fresh ?? gens.find((g) => g.holds > 0);
    if (active?.addresses.length) return active.addresses;
  }
  return readFreshVettedAddressCache(hostname);
}

/**
 * Write a vetted pin into the shared cache. Always LRU-evictable — holds live
 * in a separate map, so this never throws because of in-flight pins.
 */
export function writeVettedAddressCache(hostname: string, addresses: VettedAddress[]): void {
  if (vettedAddresses.has(hostname)) vettedAddresses.delete(hostname);
  while (vettedAddresses.size >= MAX_VETTED_CACHE_ENTRIES) {
    const victim = vettedAddresses.keys().next().value as string | undefined;
    if (victim === undefined) break;
    vettedAddresses.delete(victim);
  }
  vettedAddresses.set(hostname, {
    addresses,
    expiresAt: Date.now() + VETTED_ADDRESS_TTL_MS,
  });
}

function peekFreshCacheEntry(hostname: string): CacheEntry | undefined {
  const entry = vettedAddresses.get(hostname);
  if (!entry?.addresses.length) return undefined;
  if (Date.now() >= entry.expiresAt) {
    vettedAddresses.delete(hostname);
    return undefined;
  }
  return entry;
}

/**
 * Hold a pin for the duration of an outbound request. Copies the *fresh* shared
 * cache entry (TTL must still be valid — no silent reuse of a stale held snapshot).
 * Older in-flight generations for the same hostname may coexist until released.
 */
export function holdVettedAddress(hostname: string, orgUuid: string): PinHold {
  const org = orgKey(orgUuid);
  if (!org) {
    throw new TracelessApiError('Cannot hold vetted address: organization UUID is required.', undefined, {
      preDispatch: true,
    });
  }

  const orgCount = orgHoldCounts.get(org) ?? 0;
  if (orgCount >= MAX_ORG_HELD_PINS) {
    throw orgHoldCapError();
  }

  const cached = peekFreshCacheEntry(hostname);
  if (!cached) {
    throw pinMissingError(hostname);
  }

  const existingGens = heldPins.get(hostname);

  // Join only a still-fresh generation with the same vetted address set.
  let gen = existingGens?.find(
    (g) => g.expiresAt > Date.now() && addressesEqual(g.addresses, cached.addresses),
  );
  if (!gen) {
    // Capacity check before inserting anything — a full-map failure must leave
    // heldPins unchanged (no empty hostname placeholder).
    if (heldGenerationCount() >= MAX_HELD_PIN_ENTRIES) {
      throw heldMapFullError();
    }
    gen = {
      id: nextGenerationId++,
      addresses: cached.addresses.slice(),
      expiresAt: cached.expiresAt,
      holds: 0,
    };
    if (existingGens) existingGens.push(gen);
    else heldPins.set(hostname, [gen]);
  }

  gen.holds += 1;
  orgHoldCounts.set(org, orgCount + 1);
  return {
    hostname,
    orgUuid: org,
    addresses: gen.addresses.slice(),
    expiresAt: gen.expiresAt,
    generationId: gen.id,
  };
}

export function releaseVettedAddress(hold: PinHold): void {
  const org = orgKey(hold.orgUuid);
  const orgCount = orgHoldCounts.get(org);
  if (orgCount !== undefined) {
    if (orgCount <= 1) orgHoldCounts.delete(org);
    else orgHoldCounts.set(org, orgCount - 1);
  }

  const gens = heldPins.get(hold.hostname);
  if (!gens?.length) return;
  const idx = gens.findIndex((g) => g.id === hold.generationId);
  if (idx < 0) return;
  const gen = gens[idx];
  gen.holds = Math.max(0, gen.holds - 1);
  if (gen.holds === 0) {
    gens.splice(idx, 1);
    if (gens.length === 0) heldPins.delete(hold.hostname);
  }
}

/** Test-only: total hold refs for a hostname across generations. */
export function vettedAddressHoldCountForTests(hostname: string): number {
  const gens = heldPins.get(hostname);
  if (!gens) return 0;
  return gens.reduce((sum, g) => sum + g.holds, 0);
}

/** Test-only: concurrent holds attributed to an org. */
export function orgHeldPinCountForTests(orgUuid: string): number {
  return orgHoldCounts.get(orgKey(orgUuid)) ?? 0;
}

/** Test-only: distinct held generations currently tracked. */
export function heldPinMapSizeForTests(): number {
  return heldGenerationCount();
}

/** Test-only: hostname keys currently present in the held-pin map (sorted). */
export function heldPinHostnamesForTests(): string[] {
  return [...heldPins.keys()].sort();
}

export function resetVettedAddressCache(): void {
  vettedAddresses.clear();
  heldPins.clear();
  orgHoldCounts.clear();
}

export function vettedAddressCacheSize(): number {
  return vettedAddresses.size;
}
