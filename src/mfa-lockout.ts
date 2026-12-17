/**
 * In-memory MFA complete failed-attempt lockout.
 *
 * - Per challenge (org + transaction_id, both lower-cased): 5 failures / 15 min.
 * - Per org budget (independent of challenge entries): 20 failures / 15 min,
 *   with in-flight attempts counted against that budget at admission.
 * - Per org: at most 32 challenge entries and 32 in-flight reservations.
 * - Admissions return a reservation token; settlement is token-bound so late
 *   release/failure/success cannot debit a successor after eviction or expiry.
 * - Org-budget capacity is reserved at admit so settlement cannot lose a failure
 *   when the org map is saturated with locked entries.
 * - Store is hard-capped and fails closed (never grows past the max).
 * - Active locks, in-flight reservations, completed markers, and unexpired
 *   failure history are never evicted; at capacity the store fails closed
 *   instead of resetting another org/challenge's counters.
 * - A successful complete marks the challenge completed while sibling
 *   reservations remain; new admits for that transaction are refused until
 *   every reservation settles and the entry is deleted.
 *
 * Process-local: deploy with maxReplicas=1 (enforced at HTTP startup) or ACK
 * a Conduit/shared equivalent. See README.
 */
import { randomBytes } from 'node:crypto';
import { ArgumentError } from './types.js';

export const MFA_MAX_FAILED_ATTEMPTS = 5;
export const MFA_ORG_MAX_FAILED_ATTEMPTS = 20;
/** Max concurrent challenge entries attributed to one org (cross-tenant DoS bound). */
export const MFA_ORG_MAX_CHALLENGE_ENTRIES = 32;
/**
 * Max concurrent in-flight MFA completes attributed to one org.
 * Kept aligned with the org failure budget so outstanding work cannot exceed it.
 */
export const MFA_ORG_MAX_IN_FLIGHT = MFA_ORG_MAX_FAILED_ATTEMPTS;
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
  /**
   * Terminal success marker. Set when one reservation succeeds while siblings
   * are still in flight; blocks new admits until all reservations settle.
   */
  completed?: boolean;
  lockedUntil?: number;
  expiresAt: number;
}

interface OrgBudgetEntry {
  failures: number;
  /** Org-wide in-flight admissions (counts against the org failure budget). */
  inFlight: number;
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
  // Unexpired failure counts must survive capacity pressure — never silently reset.
  // Expired history is droppable (TTL elapsed); active locks / in-flight / completed stay.
  return (
    isActivelyLocked(entry.lockedUntil, now) ||
    entry.reservations.size > 0 ||
    entry.completed === true ||
    (entry.failures > 0 && now < entry.expiresAt)
  );
}

function orgProtected(entry: OrgBudgetEntry, now = Date.now()): boolean {
  return (
    isActivelyLocked(entry.lockedUntil, now) ||
    entry.inFlight > 0 ||
    (entry.failures > 0 && now < entry.expiresAt)
  );
}

function purgeExpiredChallenge(k: string, entry: ChallengeEntry, now = Date.now()): ChallengeEntry | undefined {
  if (now < entry.expiresAt) return entry;
  // Keep in-flight and active locks past TTL; completed entries without
  // remaining work should already have been deleted on settlement.
  if (isActivelyLocked(entry.lockedUntil, now) || entry.reservations.size > 0) return entry;
  challenges.delete(k);
  return undefined;
}

function purgeExpiredOrg(k: string, entry: OrgBudgetEntry, now = Date.now()): OrgBudgetEntry | undefined {
  if (now < entry.expiresAt) return entry;
  if (orgProtected(entry, now)) return entry;
  orgBudgets.delete(k);
  return undefined;
}

function readChallenge(orgUuid: string, transactionId: string): ChallengeEntry | undefined {
  const k = challengeKey(orgUuid, transactionId);
  const entry = challenges.get(k);
  if (!entry) return undefined;
  const kept = purgeExpiredChallenge(k, entry);
  if (!kept) return undefined;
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

function challengeCompletedMessage(): string {
  return 'MFA complete already succeeded for this transaction. Start a new challenge.';
}

function orgLockMessage(): string {
  return 'MFA complete is locked for this organization after too many failed PIN attempts. Retry later.';
}

function orgCapMessage(): string {
  return 'MFA complete is temporarily unavailable for this organization: too many concurrent challenges or in-flight attempts. Retry later.';
}

function purgeExpiredChallengeCapacity(now = Date.now()): void {
  for (const [candidate, entry] of challenges) {
    if (now < entry.expiresAt) continue;
    // TTL elapsed: drop unless an active lock, in-flight, or completed marker remains.
    if (
      isActivelyLocked(entry.lockedUntil, now) ||
      entry.reservations.size > 0 ||
      entry.completed === true
    ) {
      continue;
    }
    challenges.delete(candidate);
  }
}

function purgeExpiredOrgBudgetCapacity(now = Date.now()): void {
  for (const [candidate, entry] of orgBudgets) {
    if (now < entry.expiresAt) continue;
    if (isActivelyLocked(entry.lockedUntil, now) || entry.inFlight > 0) continue;
    orgBudgets.delete(candidate);
  }
}

function ensureChallengeCapacity(): boolean {
  const now = Date.now();
  purgeExpiredChallengeCapacity(now);
  while (challenges.size >= MFA_LOCKOUT_MAX_ENTRIES) {
    let victim: string | undefined;
    for (const [candidate, entry] of challenges) {
      // Only idle, zero-failure, unlocked entries may be dropped.
      if (challengeProtected(entry, now)) continue;
      victim = candidate;
      break;
    }
    if (victim === undefined) return false;
    challenges.delete(victim);
  }
  return true;
}

function ensureOrgBudgetCapacity(): boolean {
  const now = Date.now();
  purgeExpiredOrgBudgetCapacity(now);
  while (orgBudgets.size >= MFA_ORG_BUDGET_MAX_ENTRIES) {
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
  if (entry.lockedUntil !== undefined && !isActivelyLocked(entry.lockedUntil) && entry.inFlight === 0) {
    orgBudgets.delete(orgKey(orgUuid));
  }
}

function countOrgChallengeEntries(orgUuid: string): number {
  const prefix = `${orgKey(orgUuid)}\0`;
  let count = 0;
  const now = Date.now();
  for (const [k, entry] of challenges) {
    if (!k.startsWith(prefix)) continue;
    if (!purgeExpiredChallenge(k, entry, now)) continue;
    count += 1;
  }
  return count;
}

function assertOrgAllowed(orgUuid: string): void {
  const org = readOrgBudget(orgUuid);
  if (!org) return;
  if (isActivelyLocked(org.lockedUntil)) {
    throw new ArgumentError(orgLockMessage());
  }
  clearExpiredOrgLock(orgUuid, org);
}

/** Throws if this org/transaction (or the org budget) is locked or completed. */
export function assertMfaCompleteAllowed(orgUuid: string, transactionId: string): void {
  assertOrgAllowed(orgUuid);
  const entry = readChallenge(orgUuid, transactionId);
  if (!entry) return;
  if (entry.completed) {
    throw new ArgumentError(challengeCompletedMessage());
  }
  if (isActivelyLocked(entry.lockedUntil)) {
    throw new ArgumentError(challengeLockMessage());
  }
  clearExpiredChallengeLock(orgUuid, transactionId, entry);
}

/** Drop a challenge when no reservations remain and it is idle or completed. */
function finalizeChallengeIfSettled(orgUuid: string, transactionId: string, entry: ChallengeEntry): void {
  if (entry.reservations.size > 0) {
    writeChallenge(orgUuid, transactionId, {
      ...entry,
      expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
    });
    return;
  }
  if (entry.completed || (entry.failures === 0 && !isActivelyLocked(entry.lockedUntil))) {
    challenges.delete(challengeKey(orgUuid, transactionId));
    return;
  }
  writeChallenge(orgUuid, transactionId, {
    ...entry,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });
}

function newToken(): string {
  return randomBytes(16).toString('hex');
}

/**
 * Ensure an org-budget slot exists before the vendor call so failure settlement
 * cannot throw on capacity after consuming the challenge reservation.
 */
function reserveOrgBudgetSlot(orgUuid: string): OrgBudgetEntry {
  const existing = readOrgBudget(orgUuid);
  if (existing) {
    if (isActivelyLocked(existing.lockedUntil)) {
      throw new ArgumentError(orgLockMessage());
    }
    return existing;
  }
  const k = orgKey(orgUuid);
  if (orgBudgets.size >= MFA_ORG_BUDGET_MAX_ENTRIES && !ensureOrgBudgetCapacity()) {
    throw new ArgumentError(capacityMessage());
  }
  const fresh: OrgBudgetEntry = {
    failures: 0,
    inFlight: 0,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  orgBudgets.set(k, fresh);
  return fresh;
}

/**
 * Synchronously reserve one attempt slot before the vendor call.
 * Counts in-flight reservations against both the challenge cap and the org
 * budget so parallel calls cannot exceed either limit.
 */
export function admitMfaCompleteAttempt(orgUuid: string, transactionId: string): MfaAttemptReservation {
  assertMfaCompleteAllowed(orgUuid, transactionId);

  const org = reserveOrgBudgetSlot(orgUuid);
  if (org.failures + org.inFlight >= MFA_ORG_MAX_FAILED_ATTEMPTS) {
    throw new ArgumentError(orgLockMessage());
  }
  if (org.inFlight >= MFA_ORG_MAX_IN_FLIGHT) {
    throw new ArgumentError(orgCapMessage());
  }

  const existing = readChallenge(orgUuid, transactionId);
  const failures = existing?.failures ?? 0;
  const inFlight = existing?.reservations.size ?? 0;
  if (failures + inFlight >= MFA_MAX_FAILED_ATTEMPTS) {
    throw new ArgumentError(challengeLockMessage());
  }

  const k = challengeKey(orgUuid, transactionId);
  const replacing = challenges.has(k);
  if (!replacing) {
    if (countOrgChallengeEntries(orgUuid) >= MFA_ORG_MAX_CHALLENGE_ENTRIES) {
      throw new ArgumentError(orgCapMessage());
    }
    if (challenges.size >= MFA_LOCKOUT_MAX_ENTRIES && !ensureChallengeCapacity()) {
      throw new ArgumentError(capacityMessage());
    }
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

  // Org in-flight reserved with the challenge slot — settlement always finds the org entry.
  writeOrgBudget(orgUuid, {
    ...org,
    inFlight: org.inFlight + 1,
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
    return undefined;
  }
  entry.reservations.delete(reservation.token);
  return entry;
}

function releaseOrgInFlight(orgUuid: string): OrgBudgetEntry | undefined {
  const org = readOrgBudget(orgUuid);
  if (!org) return undefined;
  const inFlight = Math.max(0, org.inFlight - 1);
  const next: OrgBudgetEntry = {
    ...org,
    inFlight,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  };
  if (inFlight === 0 && next.failures === 0 && !isActivelyLocked(next.lockedUntil)) {
    orgBudgets.delete(orgKey(orgUuid));
    return undefined;
  }
  writeOrgBudget(orgUuid, next);
  return next;
}

/**
 * Record a confirmed wrong-PIN complete.
 * Releases the reservation token when it still matches; counts toward the
 * independent per-org budget. Stale tokens do not touch successor challenge state.
 */
export function recordMfaCompleteFailure(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);
  const org = releaseOrgInFlight(reservation.orgUuid) ?? readOrgBudget(reservation.orgUuid);

  // Org budget entry was reserved at admit; bump failures without a capacity surprise.
  const baseFailures = org?.failures ?? 0;
  const failuresOrg = baseFailures + 1;
  const orgNext: OrgBudgetEntry = {
    failures: failuresOrg,
    inFlight: org?.inFlight ?? 0,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
    ...(org?.lockedUntil && isActivelyLocked(org.lockedUntil) ? { lockedUntil: org.lockedUntil } : {}),
  };
  if (failuresOrg >= MFA_ORG_MAX_FAILED_ATTEMPTS) {
    orgNext.lockedUntil = Date.now() + MFA_LOCKOUT_TTL_MS;
  }
  writeOrgBudget(reservation.orgUuid, orgNext);
  const orgLocked = orgNext.lockedUntil !== undefined && isActivelyLocked(orgNext.lockedUntil);

  if (!entry) {
    if (orgLocked) throw new ArgumentError(orgLockMessage());
    return;
  }

  // Sibling failure after a successful complete: settle the reservation, keep
  // the terminal marker, and do not reopen challenge failure accounting.
  if (entry.completed) {
    finalizeChallengeIfSettled(reservation.orgUuid, reservation.transactionId, {
      ...entry,
      completed: true,
    });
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
 * Record a successful complete for this reservation. If sibling reservations
 * remain, keep the challenge with a terminal `completed` marker so a new admit
 * for the same transaction cannot slip through. Delete only once every
 * reservation has settled. Stale success must not erase a successor's accounting.
 */
export function recordMfaCompleteSuccess(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);
  releaseOrgInFlight(reservation.orgUuid);
  if (!entry) return;
  if (entry.reservations.size > 0) {
    writeChallenge(reservation.orgUuid, reservation.transactionId, {
      failures: 0,
      reservations: entry.reservations,
      completed: true,
      expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
    });
    return;
  }
  challenges.delete(challengeKey(reservation.orgUuid, reservation.transactionId));
}

/**
 * Release an admitted in-flight slot without counting a failure
 * (e.g. non-PIN vendor errors, DNS, timeouts). Stale tokens are no-ops.
 * When the challenge is already completed, delete only after the last sibling settles.
 */
export function releaseMfaCompleteAttempt(reservation: MfaAttemptReservation): void {
  const entry = takeReservation(reservation);
  releaseOrgInFlight(reservation.orgUuid);
  if (!entry) return;
  finalizeChallengeIfSettled(reservation.orgUuid, reservation.transactionId, entry);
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
): { failures: number; inFlight: number; locked: boolean; completed: boolean } | undefined {
  const entry = challenges.get(challengeKey(orgUuid, transactionId));
  if (!entry) return undefined;
  return {
    failures: entry.failures,
    inFlight: entry.reservations.size,
    locked: isActivelyLocked(entry.lockedUntil),
    completed: entry.completed === true,
  };
}

/** Test-only: inspect org budget. */
export function mfaOrgBudgetSnapshotForTests(
  orgUuid: string,
): { failures: number; inFlight: number; locked: boolean } | undefined {
  const entry = orgBudgets.get(orgKey(orgUuid));
  if (!entry) return undefined;
  return {
    failures: entry.failures,
    inFlight: entry.inFlight,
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

/** Test-only: seed a locked org-budget entry (no in-flight). */
export function seedMfaOrgLockForTests(orgUuid: string, failures = MFA_ORG_MAX_FAILED_ATTEMPTS): void {
  writeOrgBudget(orgUuid, {
    failures,
    inFlight: 0,
    lockedUntil: Date.now() + MFA_LOCKOUT_TTL_MS,
    expiresAt: Date.now() + MFA_LOCKOUT_TTL_MS,
  });
}
