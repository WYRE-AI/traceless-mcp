import { describe, expect, it } from 'vitest';
import { signRequest } from '../signing.js';
import { FAKE_SIGNING_SECRET } from './helpers.js';

describe('signRequest', () => {
  it('is a no-op for sidecar routes (v1.3 does not require signing on MFA/trace/password)', () => {
    const headers = signRequest({
      method: 'GET',
      url: 'https://traceless.test.example/api/v1/mfa/x/poll/y',
      body: '',
      signingSecret: FAKE_SIGNING_SECRET,
    });
    expect(headers).toEqual({});

    const postHeaders = signRequest({
      method: 'POST',
      url: 'https://traceless.test.example/api/v1/password/x',
      body: '{"password_type":"traceless_simple"}',
      signingSecret: FAKE_SIGNING_SECRET,
    });
    expect(postHeaders).toEqual({});
    // Must not invent signature header names or leak the secret into headers.
    expect(JSON.stringify(postHeaders)).not.toContain(FAKE_SIGNING_SECRET);
  });
});
