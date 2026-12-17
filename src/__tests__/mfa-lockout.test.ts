import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  admitMfaCompleteAttempt,
  assertMfaCompleteAllowed,
  MFA_LOCKOUT_MAX_ENTRIES,
  MFA_LOCKOUT_TTL_MS,
  MFA_MAX_FAILED_ATTEMPTS,
  MFA_ORG_BUDGET_MAX_ENTRIES,
  MFA_ORG_MAX_CHALLENGE_ENTRIES,
  MFA_ORG_MAX_FAILED_ATTEMPTS,
  MFA_ORG_MAX_IN_FLIGHT,
  mfaLockoutSizeForTests,
  mfaLockoutSnapshotForTests,
  mfaOrgBudgetSizeForTests,
  mfaOrgBudgetSnapshotForTests,
  recordMfaCompleteFailure,
  recordMfaCompleteSuccess,
  releaseMfaCompleteAttempt,
  resetMfaLockoutForTests,
  seedMfaChallengeFailuresForTests,
  seedMfaOrgLockForTests,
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

    let seeded = 0;
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 50; i += 1) {
      try {
        seedMfaChallengeFailuresForTests(`org-flood-${i}`, `junk-${i}`, 1);
        seeded += 1;
      } catch {
        break;
      }
    }
    expect(seeded).toBe(MFA_LOCKOUT_MAX_ENTRIES - 1);
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);
    expect(() => seedMfaChallengeFailuresForTests('org-flood-overflow', 'junk', 1)).toThrow(/capacity/i);

    expect(() => assertMfaCompleteAllowed('org-a', 'tx-keep')).toThrow(/locked/i);
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-keep')).toThrow(/locked/i);
  });

  it('admits at most MFA_MAX_FAILED_ATTEMPTS in-flight attempts before any failure', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      expect(() => admitMfaCompleteAttempt('org-a', 'tx-parallel')).not.toThrow();
    }
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-parallel')).toThrow(/locked/i);
  });

  it('keeps a completed marker while sibling reservations remain, then deletes on full settle', () => {
    const a = admitMfaCompleteAttempt('org-a', 'tx-sib');
    const b = admitMfaCompleteAttempt('org-a', 'tx-sib');
    const c = admitMfaCompleteAttempt('org-a', 'tx-sib');
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-sib')?.inFlight).toBe(3);

    recordMfaCompleteSuccess(a);
    const afterSuccess = mfaLockoutSnapshotForTests('org-a', 'tx-sib');
    expect(afterSuccess?.completed).toBe(true);
    expect(afterSuccess?.inFlight).toBe(2);
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-sib')).toThrow(/already succeeded/i);
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-sib')).toThrow(/already succeeded/i);

    releaseMfaCompleteAttempt(b);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-sib')?.completed).toBe(true);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-sib')?.inFlight).toBe(1);
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-sib')).toThrow(/already succeeded/i);

    releaseMfaCompleteAttempt(c);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-sib')).toBeUndefined();
    expect(() => admitMfaCompleteAttempt('org-a', 'tx-sib')).not.toThrow();
  });

  it('never evicts in-flight reservations under a global flood of other orgs', () => {
    for (let i = 0; i < MFA_ORG_MAX_IN_FLIGHT; i += 1) {
      admitMfaCompleteAttempt('org-fill', `inflight-${i}`);
    }
    expect(mfaLockoutSnapshotForTests('org-fill', 'inflight-0')?.inFlight).toBe(1);
    // Fill remaining global capacity with other orgs' failure history; refuse overflow.
    let seeded = 0;
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 20; i += 1) {
      try {
        seedMfaChallengeFailuresForTests(`org-other-${i}`, `junk-${i}`, 1);
        seeded += 1;
      } catch {
        break;
      }
    }
    expect(seeded).toBe(MFA_LOCKOUT_MAX_ENTRIES - MFA_ORG_MAX_IN_FLIGHT);
    expect(mfaLockoutSnapshotForTests('org-fill', 'inflight-0')?.inFlight).toBe(1);
    expect(() => admitMfaCompleteAttempt('org-fill', 'one-more')).toThrow(/organization|concurrent|capacity/i);
  });

  it('caps challenge entries per org at 32 so one tenant cannot fill the global store', () => {
    for (let i = 0; i < MFA_ORG_MAX_CHALLENGE_ENTRIES; i += 1) {
      seedMfaChallengeFailuresForTests('org-cap32', `tx-${i}`, 1);
    }
    expect(() => admitMfaCompleteAttempt('org-cap32', 'tx-overflow')).toThrow(/concurrent|organization/i);
    // Other orgs remain unaffected.
    expect(() => admitMfaCompleteAttempt('org-other', 'tx-1')).not.toThrow();
  });

  it('counts org in-flight against the org failure budget at admission', () => {
    // Leave room for 1 failure then fill remaining org budget with in-flight.
    failAttempt('org-budget-inflight', 'seed');
    const remaining = MFA_ORG_MAX_FAILED_ATTEMPTS - 1;
    for (let i = 0; i < remaining; i += 1) {
      admitMfaCompleteAttempt('org-budget-inflight', `open-${i}`);
    }
    expect(mfaOrgBudgetSnapshotForTests('org-budget-inflight')?.inFlight).toBe(remaining);
    expect(() => admitMfaCompleteAttempt('org-budget-inflight', 'blocked')).toThrow(/organization/i);
  });

  it('preserves unexpired failure history under capacity pressure (fails closed)', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS - 1; i += 1) {
      failAttempt('org-budget', 'tx-real');
    }
    expect(mfaLockoutSnapshotForTests('org-budget', 'tx-real')?.failures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);
    expect(mfaOrgBudgetSnapshotForTests('org-budget')?.failures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);

    // Drive the org budget to lock using additional challenge keys before filling the store.
    const remaining = MFA_ORG_MAX_FAILED_ATTEMPTS - (MFA_MAX_FAILED_ATTEMPTS - 1);
    for (let i = 0; i < remaining; i += 1) {
      try {
        failAttempt('org-budget', `more-${i}`);
      } catch {
        // final attempt may lock the org
      }
    }
    const orgBeforeFlood = mfaOrgBudgetSnapshotForTests('org-budget');
    expect(orgBeforeFlood?.locked).toBe(true);
    expect(orgBeforeFlood!.failures).toBeGreaterThanOrEqual(MFA_ORG_MAX_FAILED_ATTEMPTS);

    const keptChallengeFailures = mfaLockoutSnapshotForTests('org-budget', 'tx-real')?.failures;
    expect(keptChallengeFailures).toBe(MFA_MAX_FAILED_ATTEMPTS - 1);

    let seeded = 0;
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 10; i += 1) {
      try {
        seedMfaChallengeFailuresForTests(`org-fill-${i}`, `junk-${i}`, 1);
        seeded += 1;
      } catch {
        break;
      }
    }
    // org-budget already holds 1 + remaining challenge entries.
    const reserved = 1 + remaining;
    expect(seeded).toBe(MFA_LOCKOUT_MAX_ENTRIES - reserved);
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);

    // Capacity pressure must not erase unexpired challenge or org failure history.
    expect(mfaLockoutSnapshotForTests('org-budget', 'tx-real')?.failures).toBe(keptChallengeFailures);
    expect(mfaOrgBudgetSnapshotForTests('org-budget')?.failures).toBe(orgBeforeFlood!.failures);
    expect(mfaOrgBudgetSnapshotForTests('org-budget')?.locked).toBe(true);
    expect(() => admitMfaCompleteAttempt('org-budget', 'tx-real')).toThrow(/organization/i);
    expect(() => admitMfaCompleteAttempt('org-other', 'tx-1')).toThrow(/capacity/i);
  });

  it('fails closed when every challenge entry is locked and the store is at capacity', () => {
    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES; i += 1) {
      seedMfaChallengeFailuresForTests('org-cap', `locked-${i}`, MFA_MAX_FAILED_ATTEMPTS);
    }
    expect(mfaLockoutSizeForTests()).toBe(MFA_LOCKOUT_MAX_ENTRIES);
    expect(() => admitMfaCompleteAttempt('org-cap', 'new-tx')).toThrow(/capacity|concurrent|organization/i);
  });

  it('reserves org-budget capacity at admit so saturated org map cannot drop a PIN failure', () => {
    for (let i = 0; i < MFA_ORG_BUDGET_MAX_ENTRIES; i += 1) {
      seedMfaOrgLockForTests(`locked-org-${i}`);
    }
    expect(mfaOrgBudgetSizeForTests()).toBe(MFA_ORG_BUDGET_MAX_ENTRIES);
    // New org cannot admit — capacity reserved/checked before vendor.
    expect(() => admitMfaCompleteAttempt('fresh-org', 'tx-1')).toThrow(/capacity/i);
  });

  it('late settlement of a stale reservation does not debit a successor challenge', () => {
    const stale = admitMfaCompleteAttempt('org-a', 'tx-succession');
    resetMfaLockoutForTests();
    const successor = admitMfaCompleteAttempt('org-a', 'tx-succession');
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    recordMfaCompleteFailure(stale);
    const afterStaleFail = mfaLockoutSnapshotForTests('org-a', 'tx-succession');
    expect(afterStaleFail?.inFlight).toBe(1);
    expect(afterStaleFail?.failures).toBe(0);
    expect(mfaOrgBudgetSnapshotForTests('org-a')?.failures).toBe(1);

    recordMfaCompleteSuccess(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    releaseMfaCompleteAttempt(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')?.inFlight).toBe(1);

    recordMfaCompleteSuccess(successor);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-succession')).toBeUndefined();
  });

  it('stale release after expiry does not create a ghost entry for a new admission', () => {
    vi.useFakeTimers();
    const stale: MfaAttemptReservation = admitMfaCompleteAttempt('org-a', 'tx-exp');
    vi.advanceTimersByTime(MFA_LOCKOUT_TTL_MS + 1);
    resetMfaLockoutForTests();
    const next = admitMfaCompleteAttempt('org-a', 'tx-exp');
    releaseMfaCompleteAttempt(stale);
    expect(mfaLockoutSnapshotForTests('org-a', 'tx-exp')?.inFlight).toBe(1);
    releaseMfaCompleteAttempt(next);
    expect(mfaLockoutSizeForTests()).toBe(0);
  });
});
