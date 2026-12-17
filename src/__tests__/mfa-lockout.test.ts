import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  admitMfaCompleteAttempt,
  assertMfaCompleteAllowed,
  MFA_LOCKOUT_MAX_ENTRIES,
  MFA_LOCKOUT_TTL_MS,
  MFA_MAX_FAILED_ATTEMPTS,
  mfaLockoutSizeForTests,
  recordMfaCompleteFailure,
  recordMfaCompleteSuccess,
  resetMfaLockoutForTests,
} from '../mfa-lockout.js';
import { ArgumentError } from '../types.js';

afterEach(() => {
  resetMfaLockoutForTests();
  vi.useRealTimers();
});

describe('MFA complete lockout', () => {
  it(`locks after ${MFA_MAX_FAILED_ATTEMPTS} failures for the same org and transaction`, () => {
    const org = 'org-a';
    const tx = 'tx-1';
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS - 1; i += 1) {
      expect(() => recordMfaCompleteFailure(org, tx)).not.toThrow();
    }
    expect(() => recordMfaCompleteFailure(org, tx)).toThrow(ArgumentError);
    expect(() => assertMfaCompleteAllowed(org, tx)).toThrow(/locked/i);
  });

  it('does not share lockout across transactions or orgs', () => {
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        recordMfaCompleteFailure('org-a', 'tx-1');
      } catch {
        // final attempt locks
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-2')).not.toThrow();
    expect(() => assertMfaCompleteAllowed('org-b', 'tx-1')).not.toThrow();
  });

  it('clears failures after a successful complete', () => {
    recordMfaCompleteFailure('org-a', 'tx-1');
    recordMfaCompleteFailure('org-a', 'tx-1');
    recordMfaCompleteSuccess('org-a', 'tx-1');
    expect(mfaLockoutSizeForTests()).toBe(0);
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-1')).not.toThrow();
  });

  it('expires lockout after the TTL', () => {
    vi.useFakeTimers();
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      try {
        recordMfaCompleteFailure('org-a', 'tx-1');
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
        recordMfaCompleteFailure('ORG-A', 'TX-Mixed');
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
        recordMfaCompleteFailure('org-a', 'tx-keep');
      } catch {
        // locked
      }
    }
    expect(() => assertMfaCompleteAllowed('org-a', 'tx-keep')).toThrow(/locked/i);

    for (let i = 0; i < MFA_LOCKOUT_MAX_ENTRIES + 50; i += 1) {
      recordMfaCompleteFailure('org-flood', `junk-${i}`);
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
});
