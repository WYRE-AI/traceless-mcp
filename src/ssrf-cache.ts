import type { VettedAddress } from './ssrf-types.js';
import { TracelessApiError } from './types.js';

interface CacheEntry {
  addresses: VettedAddress[];
  expiresAt: number;
}

interface HeldEntry {
  addresses: VettedAddress[];
  /** Concurrent in-flight holds for this hostname (any tenant). */
  holds: number;
}

/** Max distinct hostnames retained in the shared (evictable) pin cache. */
export const MAX_VETTED_CACHE_ENTRIES = 256;

/**
 * Max distinct hostnames in the held-pin map. Separate from the shared cache so
 * in-flight pins never block eviction of vetted entries for other tenants.
 */
export const MAX_HELD_PIN_ENTRIES = 256;

/**
 * Max concurrent pin holds attributed to one org across all tools.
 * Over-cap fails that tenant only (pre-dispatch); other tenants keep validating.
 */
export const MAX_ORG_HELD_PINS = 32;

/** How long a vetted pin remains usable before re-resolution (when not held). */
export const VETTED_ADDRESS_TTL_MS = 60_000;

/** Opaque hold handle; release with the same object. */
export interface PinHold {
  readonly hostname: string;
  readonly orgUuid: string;
}

const vettedAddresses = new Map<string, CacheEntry>();
const heldPins = new Map<string, HeldEntry>();
/** Concurrent hold count per normalised org UUID. */
const orgHoldCounts = new Map<string, number>();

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

export function readVettedAddressCache(hostname: string): VettedAddress[] | undefined {
  const held = heldPins.get(hostname);
  if (held?.addresses.length) {
    return held.addresses;
  }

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

/**
 * Hold a pin for the duration of an outbound request so dial-time lookup cannot
 * lose it to TTL expiry or LRU eviction between preflight and connect.
 * Copies the vetted addresses into the held map (shared cache stays evictable).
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

  let held = heldPins.get(hostname);
  if (!held) {
    const cached = vettedAddresses.get(hostname);
    if (!cached?.addresses.length) {
      throw pinMissingError(hostname);
    }
    if (heldPins.size >= MAX_HELD_PIN_ENTRIES) {
      throw heldMapFullError();
    }
    held = { addresses: cached.addresses.slice(), holds: 0 };
    heldPins.set(hostname, held);
  }

  held.holds += 1;
  orgHoldCounts.set(org, orgCount + 1);
  return { hostname, orgUuid: org };
}

export function releaseVettedAddress(hold: PinHold): void {
  const org = orgKey(hold.orgUuid);
  const orgCount = orgHoldCounts.get(org);
  if (orgCount !== undefined) {
    if (orgCount <= 1) orgHoldCounts.delete(org);
    else orgHoldCounts.set(org, orgCount - 1);
  }

  const held = heldPins.get(hold.hostname);
  if (!held) return;
  held.holds = Math.max(0, held.holds - 1);
  if (held.holds === 0) {
    heldPins.delete(hold.hostname);
  }
}

/** Test-only: inspect hold count for a hostname. */
export function vettedAddressHoldCountForTests(hostname: string): number {
  return heldPins.get(hostname)?.holds ?? 0;
}

/** Test-only: concurrent holds attributed to an org. */
export function orgHeldPinCountForTests(orgUuid: string): number {
  return orgHoldCounts.get(orgKey(orgUuid)) ?? 0;
}

/** Test-only: distinct hostnames currently held. */
export function heldPinMapSizeForTests(): number {
  return heldPins.size;
}

export function resetVettedAddressCache(): void {
  vettedAddresses.clear();
  heldPins.clear();
  orgHoldCounts.clear();
}

export function vettedAddressCacheSize(): number {
  return vettedAddresses.size;
}
