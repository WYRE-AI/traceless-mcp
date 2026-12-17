import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  admitMfaCompleteAttempt,
  assertMfaCompleteAllowed,
  MFA_LOCKOUT_MAX_ENTRIES,
  MFA_LOCKOUT_TTL_MS,
  MFA_MAX_FAILED_ATTEMPTS,
  MFA_ORG_MAX_FAILED_ATTEMPTS,
  mfaLockoutSizeForTests,
  mfaLockoutSnapshotForTests,
  mfaOrgBudgetSnapshotForTests,
  recordMfaCompleteFailure,
  recordMfaCompleteSuccess,
  releaseMfaCompleteAttempt,
  resetMfaLockoutForTests,
  seedMfaChallengeFailuresForTests,
  type MfaAttemptReservation,
} from '../mfa-lockout.js';
import { ArgumentError } from '../types.js';

afterEach(() => {
  resetMfaLockoutForTests();
  vi.useRealTimers();
});

function failAttempt(org: string, tx: string): void {
  const reservation = admitMfaCompleteAttempt(org, tx);
  recordMfaCompleteFailure(reservation);
}

describe('MFA complete lockout', () => {
  it(`locks after ${MFA_MAX_FAILED_ATTEMPTS} failures for the same org and transaction`, () => {
    const org = 'org-a';
    const tx = 'tx-1';
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS - 1; i += 1) {
      expect(() => failAttempt(org, tx)).not.toThrow();
    }
    expect(() => failAttempt(org, tx)).toThrow(ArgumentError);
    expect(() => assertMfaCompleteAllowed(org, tx)).toThrow(/locked/i);
  });

  it('does not share challenge lockout across transactions or orgs', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        failAttempt('org-a', 'tx-1');
      } catch {
        // final attempt locks
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-2')).not.toThrow();
    expect(() => assertMfaCompleteAllowed('org-b', 'tx-1')).not.toThrow();
  });

  it('clears failures after a successful complete', () => {
    failAttempt('org-a', 'tx-1');
    failAttempt('org-a', 'tx-1');
    const reservation = admitMfaCompleteAttempt('org-a', 'tx-1');
    recordMfaCompleteSuccess(reservation);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-1')).toBeUndefined();
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-1')).not.toThrow();
  });

  it('expires lockout after the TTL', () => {
    vi.useFakeTimers();
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        failAttempt('org-a', 'tx-1');
      } catch {
        // locked
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-1')).toThrow(ArgumentError);
    vi.advanceTimersByTime(MFA_LOCKOUT_TTL_MS + 1);
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-1')).not.toThrow();
  });

  it('lower-cases transaction_id so case variants share one counter', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        failAttempt('ORG-A', 'TX-Mixed');
      } catch {
        // locked
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-mixed')).toThrow(/locked/i);
    expect(() => admitMfaCompleteAttempt('Org-A', 'Tx-Mixed')).toThrow(/locked/i);
  });

  it('never evicts an active lock when the store is flooded with junk ids', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        failAttempt('org-a', 'tx-keep');
      } catch {
        // locked
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-keep')).toThrow(/locked/i);

    // Flood with unprotected single-failure entries from other orgs (evictable).
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 50; i += 1) {
      seedMfaChallengeFailuresForTests(`org-flood-${i}`, `junk-${i}`, 1);
    }

    expect(() => assertMfaCompleteAllowed('org-a', 'tx-keep')).toThrow(/locked/i);
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-keep')).toThrow(/locked/i);
  });

  it('admits at most MFA_MAX_FAILED_ATTEMPTS in-flight attempts before any failure', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      expect(() => admitMfaCompleteAttempt('org-a', 'tx-parallel')).not.toThrow();
    }
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-parallel')).toThrow(/locked/i);
  });

  it('never evicts in-flight reservations; rejects new admits when the store is full of protected entries', () => {
    // Fill the store with in-flight reservations (protected from eviction).
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES; i += 1) {
      admitMfaCompleteAttempt('org-fill', `inflight-${i}`);
    }
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);
    expect(() => admitMfaCompleteAttempt('org-fill', 'one-more')).toThrow(/capacity/i);
    // Original reservations remain.
    expect(mfaLockoutSnapshotForTests('org-fill', 'inflight-0')?.inFlight).toBe(1);
  });

  it('org failed-attempt budget survives challenge-entry eviction floods', () => {
    // Four failures on the real challenge (below the per-challenge lock).
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS - 1; i += 1) {
      failAttempt('org-budget', 'tx-real');
    }
    expect(mfaLockoutSnapshotForTests('org-budget', 'tx-real')?.failures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);
    expect(mfaOrgBudgetSnapshotForTests('org-budget')?.failures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);

    // Evict the challenge entry with unrelated unprotected traffic.
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 10; i += 1) {
      seedMfaChallengeFailuresForTests(`org-evict-${i}`, `junk-${i}`, 1);
    }
    // Challenge entry may be gone, but org budget must retain the four failures.
    expect(mfaOrgBudgetSnapshotForTests('org-budget')?.failures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);

    // Continue failing on fresh transaction ids until the org budget locks.
    const remaining = MFA_ORG_MAX_FAILED_ATTEMPTS - (MFA_MAX_FAILED_ATTEMPTS - 1);
    for (let i = 0; i < remaining; i += 1) {
      try {
        failAttempt('org-budget', `more-${i}`);
      } catch {
        // final attempt may lock the org
      }
    }

    const org = mfaOrgBudgetSnapshotForTests('org-budget');
    expect(org).toBeDefined();
    expect(org!.failures).toBeGreaterThanOrEqual(MFA_ORG_MAX_FAILED_ATTEMPTS);
    expect(org!.locked).toBe(true);
    expect(() => admitMfaCompleteAttempt('org-budget', 'tx-real')).toThrow(/organization/i);
    // Other orgs are unaffected.
    expect(() => admitMfaCompleteAttempt('org-other', 'tx-1')).not.toThrow();
  });

  it('fails closed when every challenge entry is locked and the store is at capacity', () => {
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES; i += 1) {
      seedMfaChallengeFailuresForTests('org-cap', `locked-${i}`, MFA_MAX_FAILED_ATTEMPTS);
    }
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);
    expect(() => admitMfaCompleteAttempt('org-cap', 'new-tx')).toThrow(/capacity/i);
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);
  });

  it('late settlement of a stale reservation does not debit a successor challenge', () => {
    const stale = admitMfaCompleteAttempt('org-a', 'tx-succession');
    // Simulate eviction + successor by deleting and re-admitting under the same key.
    resetMfaLockoutForTests();
    const successor = admitMfaCompleteAttempt('org-a', 'tx-succession');
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    // Stale failure: must not consume the successor's in-flight slot or add challenge failures.
    recordMfaCompleteFailure(stale);
    const afterStaleFail = mfaLockoutSnapshotForTests('org-a', 'tx-succession');
    expect(afterStaleFail?.inFlight).toBe(1);
    expect(afterStaleFail?.failures).toBe(0);
    // Org budget still counts the real vendor failure behind the stale reservation.
    expect(mfaOrgBudgetSnapshotForTests('org-a')?.failures).toBe(1);

    // Stale success must not erase the successor.
    recordMfaCompleteSuccess(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    // Stale release must not debit the successor.
    releaseMfaCompleteAttempt(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    // Successor settles cleanly.
    recordMfaCompleteSuccess(successor);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')).toBeUndefined();
  });

  it('stale release after expiry does not create a ghost entry for a new admission', () => {
    vi.useFakeTimers();
    const stale: MfaAttemptReservation = admitMfaCompleteAttempt('org-a', 'tx-exp');
    vi.advanceTimersByTime(MFA_LOCKOUT_TTL_MS + 1);
    // Entry expired with an unfinished reservation — protected until settled or TTL with protection rules.
    // Force clear via reset simulation of lost entry:
    resetMfaLockoutForTests();
    const next = admitMfaCompleteAttempt('org-a', 'tx-exp');
    releaseMfaCompleteAttempt(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-exp')?.inFlight).toBe(1);
    releaseMfaCompleteAttempt(next);
    expect(mfaLockoutSizeForTests()).toBe(0);
  });
});
