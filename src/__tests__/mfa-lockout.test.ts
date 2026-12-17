import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  assertMfaCompleteAllowed,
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
});
