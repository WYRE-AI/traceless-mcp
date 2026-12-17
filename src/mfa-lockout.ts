/**
 * In-memory MFA complete failed-attempt lockout.
 * Keyed by org + transaction_id (both lower-cased). Bounded size and TTL.
 * Active locks are never evicted. Single-replica caveat (see README).
 */
import { ArgumentError } from './types.js';

export const MFA_MAX_FAILED_ATTEMPTS = 5;
export const MFA_LOCKOUT_TTL_MS = 15 * 60_000;
export const MFA_LOCKOUT_MAX_ENTRIES = 1024;

interface LockoutEntry {
  /** Completed failed attempts (vendor rejection). */
  failures: number;
  /** Attempts admitted but not yet finished (in-flight vendor calls). */
  inFlight: number;
  lockedUntil?: number;
  expiresAt: number;
}

const store = new Map<string, LockoutEntry>();

function key(orgUuid: string, transactionId: string): string {
  return `${orgUuid.trim().toLowerCase()}\0${transactionId.trim().toLowerCase()}`;
}

function isActivelyLocked(entry: LockoutEntry, now = Date.now()): boolean {
  return entry.lockedUntil !== undefined && now < entry.lockedUntil;
}

function read(orgUuid: string, transactionId: string): LockoutEntry | undefined {
  const k = key(orgUuid, transactionId);
  const entry = store.get(k);
  if (!entry) return undefined;
  if (Date.now() >= entry.expiresAt) {
    store.delete(k);
    return undefined;
  }
  // Refresh LRU order among non-locked traffic; locked entries stay pinned.
  store.delete(k);
  store.set(k, entry);
  return entry;
}

/** Evict oldest unlocked entries only — never an entry with an active lock. */
function evictUnlockedIfNeeded(): void {
  while (store.size >= MFA_LOCKOUT_MAX_ENTRIES) {
    const now = Date.now();
    let victim: string | undefined;
    for (const [candidate, entry] of store) {
      if (isActivelyLocked(entry, now)) continue;
      victim = candidate;
      break;
    }
    if (victim === undefined) break;
    store.delete(victim);
  }
}

function write(orgUuid: string, transactionId: string, entry: LockoutEntry): void {
  const k = key(orgUuid, transactionId);
  if (store.has(k)) store.delete(k);
  evictUnlockedIfNeeded();
  store.set(k, entry);
}

function lockoutMessage(): string {
  return 'MFA complete is locked for this transaction after too many failed PIN attempts. Start a new challenge.';
}

/** Throws if this org/transaction is locked out of further MFA complete attempts. */
export function assertMfaCompleteAllowed(orgUuid: string, transactionId: string): void {
  const entry = read(orgUuid, transactionId);
  if (!entry) return;
  if (isActivelyLocked(entry)) {
    throw new ArgumentError(lockoutMessage());
  }
  if (entry.lockedUntil !== undefined) {
    // Lock window elapsed; clear and allow.
    store.delete(key(orgUuid, transactionId));
  }
}

/**
 * Synchronously reserve one attempt slot before the vendor call.
 * Counts in-flight attempts against the cap so parallel calls cannot exceed it.
 */
export function admitMfaCompleteAttempt(orgUuid: string, transactionId: string): void {
  assertMfaCompleteAllowed(orgUuid, transactionId);
  const existing = read(orgUuid, transactionId);
  const failures = existing?.failures ?? 0;
  const inFlight = existing?.inFlight ?? 0;
  if (failures + inFlight >= MFA_MAX_FAILED_ATTEMPTS) {
    throw new ArgumentError(lockoutMessage());
  }
  write(orgUuid, transactionId, {
    failures,
    inFlight: inFlight + 1,
    lockedUntil: existing?.lockedUntil,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });
}

/**
 * Record a failed complete (wrong PIN / upstream rejection).
 * Releases one in-flight slot and increments failures; locks at the cap.
 */
export function recordMfaCompleteFailure(orgUuid: string, transactionId: string): void {
  const existing = read(orgUuid, transactionId);
  const inFlight = Math.max(0, (existing?.inFlight ?? 1) - 1);
  const failures = (existing?.failures ?? 0) + 1;
  const entry: LockoutEntry = {
    failures,
    inFlight,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  if (failures >= MFA_MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + MFA_LOCKOUT_TTL_MS;
  }
  write(orgUuid, transactionId, entry);
  if (entry.lockedUntil) {
    throw new ArgumentError(lockoutMessage());
  }
}

/** Clear failure / in-flight state after a successful complete. */
export function recordMfaCompleteSuccess(orgUuid: string, transactionId: string): void {
  store.delete(key(orgUuid, transactionId));
}

/**
 * Release an admitted in-flight slot without counting a failure
 * (e.g. unexpected non-vendor error after admit).
 */
export function releaseMfaCompleteAttempt(orgUuid: string, transactionId: string): void {
  const existing = read(orgUuid, transactionId);
  if (!existing) return;
  const inFlight = Math.max(0, existing.inFlight - 1);
  if (inFlight === 0 && existing.failures === 0 && !isActivelyLocked(existing)) {
    store.delete(key(orgUuid, transactionId));
    return;
  }
  write(orgUuid, transactionId, {
    ...existing,
    inFlight,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });
}

/** Test-only. */
export function resetMfaLockoutForTests(): void {
  store.clear();
}

/** Test-only: inspect entry count. */
export function mfaLockoutSizeForTests(): number {
  return store.size;
}

/** Test-only: inspect in-flight + failure totals for a key. */
export function mfaLockoutSnapshotForTests(
  orgUuid: string,
  transactionId: string,
): { failures: number; inFlight: number; locked: boolean } | undefined {
  const entry = store.get(key(orgUuid, transactionId));
  if (!entry) return undefined;
  return {
    failures: entry.failures,
    inFlight: entry.inFlight,
    locked: isActivelyLocked(entry),
  };
}
