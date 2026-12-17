/**
 * In-memory MFA complete failed-attempt lockout.
 * Keyed by org + transaction_id. Bounded size and TTL; single-replica caveat.
 */
import { ArgumentError } from './types.js';

export const MFA_MAX_FAILED_ATTEMPTS = 5;
export const MFA_LOCKOUT_TTL_MS = 15 * 60_000;
export const MFA_LOCKOUT_MAX_ENTRIES = 1024;

interface LockoutEntry {
  failures: number;
  lockedUntil?: number;
  expiresAt: number;
}

const store = new Map<string, LockoutEntry>();

function key(orgUuid: string, transactionId: string): string {
  return `${orgUuid.trim().toLowerCase()}\0${transactionId.trim()}`;
}

function read(orgUuid: string, transactionId: string): LockoutEntry | undefined {
  const k = key(orgUuid, transactionId);
  const entry = store.get(k);
  if (!entry) return undefined;
  if (Date.now() >= entry.expiresAt) {
    store.delete(k);
    return undefined;
  }
  store.delete(k);
  store.set(k, entry);
  return entry;
}

function write(orgUuid: string, transactionId: string, entry: LockoutEntry): void {
  const k = key(orgUuid, transactionId);
  if (store.has(k)) store.delete(k);
  while (store.size >= MFA_LOCKOUT_MAX_ENTRIES) {
    const oldest = store.keys().next().value;
    if (oldest === undefined) break;
    store.delete(oldest);
  }
  store.set(k, entry);
}

/** Throws if this org/transaction is locked out of further MFA complete attempts. */
export function assertMfaCompleteAllowed(orgUuid: string, transactionId: string): void {
  const entry = read(orgUuid, transactionId);
  if (!entry?.lockedUntil) return;
  if (Date.now() < entry.lockedUntil) {
    throw new ArgumentError(
      'MFA complete is locked for this transaction after too many failed PIN attempts. Start a new challenge.',
    );
  }
  // Lock expired with the entry TTL window; clear and allow.
  store.delete(key(orgUuid, transactionId));
}

/** Record a failed complete (wrong PIN / upstream rejection). Locks after MFA_MAX_FAILED_ATTEMPTS. */
export function recordMfaCompleteFailure(orgUuid: string, transactionId: string): void {
  const existing = read(orgUuid, transactionId);
  const failures = (existing?.failures ?? 0) + 1;
  const entry: LockoutEntry = {
    failures,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  if (failures >= MFA_MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + MFA_LOCKOUT_TTL_MS;
  }
  write(orgUuid, transactionId, entry);
  if (entry.lockedUntil) {
    throw new ArgumentError(
      'MFA complete is locked for this transaction after too many failed PIN attempts. Start a new challenge.',
    );
  }
}

/** Clear failure state after a successful complete. */
export function recordMfaCompleteSuccess(orgUuid: string, transactionId: string): void {
  store.delete(key(orgUuid, transactionId));
}

/** Test-only. */
export function resetMfaLockoutForTests(): void {
  store.clear();
}

/** Test-only: inspect entry count. */
export function mfaLockoutSizeForTests(): number {
  return store.size;
}
