/**
 * In-memory MFA complete failed-attempt lockout.
 *
 * - Per challenge (org + transaction_id, both lower-cased): 5 failures / 15 min.
 * - Per org budget (independent of challenge entries): 20 failures / 15 min.
 * - Admissions return a reservation token; settlement is token-bound so late
 *   release/failure/success cannot debit a successor after eviction or expiry.
 * - Store is hard-capped and fails closed (never grows past the max).
 * - Active locks and in-flight reservations are never evicted.
 *
 * Process-local: deploy with maxReplicas=1 (enforced at HTTP startup) or ACK
 * a Conduit/shared equivalent. See README.
 */
import { randomBytes } from 'node:crypto';
import { ArgumentError } from './types.js';

export const MFA_MAX_FAILED_ATTEMPTS = 5;
export const MFA_ORG_MAX_FAILED_ATTEMPTS = 20;
export const MFA_LOCKOUT_TTL_MS = 15 * 60_000;
export const MFA_LOCKOUT_MAX_ENTRIES = 1024;
export const MFA_ORG_BUDGET_MAX_ENTRIES = 1024;

/** Opaque handle returned by admit; required for every settlement call. */
export interface MfaAttemptReservation {
  readonly token: string;
  readonly orgUuid: string;
  readonly transactionId: string;
}

interface ChallengeEntry {
  failures: number;
  /** Tokens for attempts admitted but not yet settled. */
  reservations: Set<string>;
  lockedUntil?: number;
  expiresAt: number;
}

interface OrgBudgetEntry {
  failures: number;
  lockedUntil?: number;
  expiresAt: number;
}

const challenges = new Map<string, ChallengeEntry>();
const orgBudgets = new Map<string, OrgBudgetEntry>();

function challengeKey(orgUuid: string, transactionId: string): string {
  return `${orgUuid.trim().toLowerCase()}\0${transactionId.trim().toLowerCase()}`;
}

function orgKey(orgUuid: string): string {
  return orgUuid.trim().toLowerCase();
}

function isActivelyLocked(lockedUntil: number | undefined, now = Date.now()): boolean {
  return lockedUntil !== undefined && now < lockedUntil;
}

function challengeProtected(entry: ChallengeEntry, now = Date.now()): boolean {
  return isActivelyLocked(entry.lockedUntil, now) || entry.reservations.size > 0;
}

function orgProtected(entry: OrgBudgetEntry, now = Date.now()): boolean {
  return isActivelyLocked(entry.lockedUntil, now);
}

function purgeExpiredChallenge(k: string, entry: ChallengeEntry, now = Date.now()): ChallengeEntry | undefined {
  if (now < entry.expiresAt) return entry;
  // TTL elapsed: drop the entry (including abandoned in-flight reservations).
  // Late settlement becomes a harmless stale no-op. Active locks refresh expiresAt
  // when set, so they are not purged here while lockedUntil is still in the future.
  if (isActivelyLocked(entry.lockedUntil, now)) return entry;
  challenges.delete(k);
  return undefined;
}

function purgeExpiredOrg(k: string, entry: OrgBudgetEntry, now = Date.now()): OrgBudgetEntry | undefined {
  if (now >= entry.expiresAt && !orgProtected(entry, now)) {
    orgBudgets.delete(k);
    return undefined;
  }
  return entry;
}

function readChallenge(orgUuid: string, transactionId: string): ChallengeEntry | undefined {
  const k = challengeKey(orgUuid, transactionId);
  const entry = challenges.get(k);
  if (!entry) return undefined;
  const kept = purgeExpiredChallenge(k, entry);
  if (!kept) return undefined;
  // Refresh LRU order among non-protected traffic.
  if (!challengeProtected(kept)) {
    challenges.delete(k);
    challenges.set(k, kept);
  }
  return kept;
}

function readOrgBudget(orgUuid: string): OrgBudgetEntry | undefined {
  const k = orgKey(orgUuid);
  const entry = orgBudgets.get(k);
  if (!entry) return undefined;
  const kept = purgeExpiredOrg(k, entry);
  if (!kept) return undefined;
  if (!orgProtected(kept)) {
    orgBudgets.delete(k);
    orgBudgets.set(k, kept);
  }
  return kept;
}

function capacityMessage(): string {
  return 'MFA complete is temporarily unavailable: the lockout store is at capacity. Retry after the lockout window, or start a new challenge.';
}

function challengeLockMessage(): string {
  return 'MFA complete is locked for this transaction after too many failed PIN attempts. Start a new challenge.';
}

function orgLockMessage(): string {
  return 'MFA complete is locked for this organization after too many failed PIN attempts. Retry later.';
}

/**
 * Evict oldest unprotected challenge entries only.
 * Returns false when the store is full and nothing safe can be removed (fail closed).
 */
function ensureChallengeCapacity(): boolean {
  while (challenges.size >= MFA_LOCKOUT_MAX_ENTRIES) {
    const now = Date.now();
    let victim: string | undefined;
    for (const [candidate, entry] of challenges) {
      if (challengeProtected(entry, now)) continue;
      victim = candidate;
      break;
    }
    if (victim === undefined) return false;
    challenges.delete(victim);
  }
  return true;
}

/** Evict oldest unprotected org budget entries. Fail closed when all are locked. */
function ensureOrgBudgetCapacity(): boolean {
  while (orgBudgets.size >= MFA_ORG_BUDGET_MAX_ENTRIES) {
    const now = Date.now();
    let victim: string | undefined;
    for (const [candidate, entry] of orgBudgets) {
      if (orgProtected(entry, now)) continue;
      victim = candidate;
      break;
    }
    if (victim === undefined) return false;
    orgBudgets.delete(victim);
  }
  return true;
}

function writeChallenge(orgUuid: string, transactionId: string, entry: ChallengeEntry): void {
  const k = challengeKey(orgUuid, transactionId);
  if (challenges.has(k)) challenges.delete(k);
  if (!ensureChallengeCapacity()) {
    throw new ArgumentError(capacityMessage());
  }
  challenges.set(k, entry);
}

function writeOrgBudget(orgUuid: string, entry: OrgBudgetEntry): void {
  const k = orgKey(orgUuid);
  if (orgBudgets.has(k)) orgBudgets.delete(k);
  if (!ensureOrgBudgetCapacity()) {
    throw new ArgumentError(capacityMessage());
  }
  orgBudgets.set(k, entry);
}

function clearExpiredChallengeLock(orgUuid: string, transactionId: string, entry: ChallengeEntry): void {
  if (entry.lockedUntil !== undefined && !isActivelyLocked(entry.lockedUntil)) {
    challenges.delete(challengeKey(orgUuid, transactionId));
  }
}

function clearExpiredOrgLock(orgUuid: string, entry: OrgBudgetEntry): void {
  if (entry.lockedUntil !== undefined && !isActivelyLocked(entry.lockedUntil)) {
    orgBudgets.delete(orgKey(orgUuid));
  }
}

function assertOrgAllowed(orgUuid: string): void {
  const org = readOrgBudget(orgUuid);
  if (!org) return;
  if (isActivelyLocked(org.lockedUntil)) {
    throw new ArgumentError(orgLockMessage());
  }
  clearExpiredOrgLock(orgUuid, org);
}

/** Throws if this org/transaction (or the org budget) is locked. */
export function assertMfaCompleteAllowed(orgUuid: string, transactionId: string): void {
  assertOrgAllowed(orgUuid);
  const entry = readChallenge(orgUuid, transactionId);
  if (!entry) return;
  if (isActivelyLocked(entry.lockedUntil)) {
    throw new ArgumentError(challengeLockMessage());
  }
  clearExpiredChallengeLock(orgUuid, transactionId, entry);
}

function newToken(): string {
  return randomBytes(16).toString('hex');
}

/**
 * Synchronously reserve one attempt slot before the vendor call.
 * Counts in-flight reservations against the challenge cap so parallel calls
 * cannot exceed it. Returns a token that must be used for settlement.
 */
export function admitMfaCompleteAttempt(orgUuid: string, transactionId: string): MfaAttemptReservation {
  assertMfaCompleteAllowed(orgUuid, transactionId);

  const existing = readChallenge(orgUuid, transactionId);
  const failures = existing?.failures ?? 0;
  const inFlight = existing?.reservations.size ?? 0;
  if (failures + inFlight >= MFA_MAX_FAILED_ATTEMPTS) {
    throw new ArgumentError(challengeLockMessage());
  }

  // Fail closed before inserting when the store is saturated with protected entries.
  const k = challengeKey(orgUuid, transactionId);
  const replacing = challenges.has(k);
  if (!replacing && challenges.size >= MFA_LOCKOUT_MAX_ENTRIES && !ensureChallengeCapacity()) {
    throw new ArgumentError(capacityMessage());
  }

  const token = newToken();
  const reservations = new Set(existing?.reservations);
  reservations.add(token);
  writeChallenge(orgUuid, transactionId, {
    failures,
    reservations,
    lockedUntil: existing?.lockedUntil,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });

  return {
    token,
    orgUuid: orgUuid.trim().toLowerCase(),
    transactionId: transactionId.trim().toLowerCase(),
  };
}

function takeReservation(reservation: MfaAttemptReservation): ChallengeEntry | undefined {
  const entry = readChallenge(reservation.orgUuid, reservation.transactionId);
  if (!entry || !entry.reservations.has(reservation.token)) {
    // Stale: entry was evicted/expired/replaced, or already settled. Harmless no-op.
    return undefined;
  }
  entry.reservations.delete(reservation.token);
  return entry;
}

/** Count one org-level failure. Returns whether the org is now locked. May throw on store capacity. */
function bumpOrgFailure(orgUuid: string): boolean {
  const existing = readOrgBudget(orgUuid);
  if (existing && isActivelyLocked(existing.lockedUntil)) {
    // Already locked; refresh expiry but do not grow past the window.
    writeOrgBudget(orgUuid, {
      ...existing,
      expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
    });
    return true;
  }

  const failures = (existing?.failures ?? 0) + 1;
  const entry: OrgBudgetEntry = {
    failures,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  if (failures >= MFA_ORG_MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + MFA_LOCKOUT_TTL_MS;
  }
  writeOrgBudget(orgUuid, entry);
  return entry.lockedUntil !== undefined;
}

/**
 * Record a failed complete (wrong PIN / upstream rejection).
 * Releases the reservation token when it still matches; always counts toward
 * the independent per-org budget. Stale tokens do not touch successor state.
 */
export function recordMfaCompleteFailure(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);

  // Org budget is independent of challenge-entry lifetime / eviction.
  const orgLocked = bumpOrgFailure(reservation.orgUuid);

  if (!entry) {
    if (orgLocked) throw new ArgumentError(orgLockMessage());
    return;
  }

  const failures = entry.failures + 1;
  const next: ChallengeEntry = {
    failures,
    reservations: entry.reservations,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  if (failures >= MFA_MAX_FAILED_ATTEMPTS) {
    next.lockedUntil = Date.now() + MFA_LOCKOUT_TTL_MS;
  }
  writeChallenge(reservation.orgUuid, reservation.transactionId, next);

  if (next.lockedUntil) {
    throw new ArgumentError(challengeLockMessage());
  }
  if (orgLocked) {
    throw new ArgumentError(orgLockMessage());
  }
}

/**
 * Clear this challenge after a successful complete, only if the reservation
 * still owns a slot. Stale success must not erase a successor's accounting.
 */
export function recordMfaCompleteSuccess(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);
  if (!entry) return;
  // Challenge completed — drop the entry; sibling tokens become stale no-ops.
  challenges.delete(challengeKey(reservation.orgUuid, reservation.transactionId));
}

/**
 * Release an admitted in-flight slot without counting a failure
 * (e.g. unexpected non-vendor error after admit). Stale tokens are no-ops.
 */
export function releaseMfaCompleteAttempt(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);
  if (!entry) return;
  if (entry.reservations.size === 0 && entry.failures === 0 && !isActivelyLocked(entry.lockedUntil)) {
    challenges.delete(challengeKey(reservation.orgUuid, reservation.transactionId));
    return;
  }
  writeChallenge(reservation.orgUuid, reservation.transactionId, {
    ...entry,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });
}

/** Test-only. */
export function resetMfaLockoutForTests(): void {
  challenges.clear();
  orgBudgets.clear();
}

/** Test-only: challenge entry count. */
export function mfaLockoutSizeForTests(): number {
  return challenges.size;
}

/** Test-only: org budget entry count. */
export function mfaOrgBudgetSizeForTests(): number {
  return orgBudgets.size;
}

/** Test-only: inspect challenge entry. */
export function mfaLockoutSnapshotForTests(
  orgUuid: string,
  transactionId: string,
): { failures: number; inFlight: number; locked: boolean } | undefined {
  const entry = challenges.get(challengeKey(orgUuid, transactionId));
  if (!entry) return undefined;
  return {
    failures: entry.failures,
    inFlight: entry.reservations.size,
    locked: isActivelyLocked(entry.lockedUntil),
  };
}

/** Test-only: inspect org budget. */
export function mfaOrgBudgetSnapshotForTests(
  orgUuid: string,
): { failures: number; locked: boolean } | undefined {
  const entry = orgBudgets.get(orgKey(orgUuid));
  if (!entry) return undefined;
  return {
    failures: entry.failures,
    locked: isActivelyLocked(entry.lockedUntil),
  };
}

/**
 * Test-only: insert a challenge entry with failures and no reservations
 * (simulates post-failure state) without going through admit.
 */
export function seedMfaChallengeFailuresForTests(
  orgUuid: string,
  transactionId: string,
  failures: number,
): void {
  writeChallenge(orgUuid, transactionId, {
    failures,
    reservations: new Set(),
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
    ...(failures >= MFA_MAX_FAILED_ATTEMPTS
      ? { lockedUntil: Date.now() + MFA_LOCKOUT_TTL_MS }
      : {}),
  });
}
