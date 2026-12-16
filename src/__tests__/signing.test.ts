import { describe, expect, it } from 'vitest';
import { signRequest, SigningNotConfiguredError } from '../signing.js';
import { FAKE_SIGNING_SECRET } from './helpers.js';

describe('signRequest', () => {
  it('throws SigningNotConfiguredError and does not invent an algorithm', () => {
    expect(() =>
      signRequest({
        method: 'GET',
        url: 'https://traceless.test.example/api/v1/mfa/x/poll/y',
        body: '',
        signingSecret: FAKE_SIGNING_SECRET,
      }),
    ).toThrow(SigningNotConfiguredError);

    try {
      signRequest({
        method: 'POST',
        url: 'https://traceless.test.example/api/v1/password/x',
        body: '{"password_type":"traceless_simple"}',
        signingSecret: FAKE_SIGNING_SECRET,
      });
      expect.unreachable('expected throw');
    } catch (err) {
      expect(err).toBeInstanceOf(SigningNotConfiguredError);
      expect((err as Error).message).toMatch(/not implemented/i);
      expect((err as Error).message).toMatch(/HMAC|securitySchemes|algorithm/i);
      expect((err as Error).message).not.toContain(FAKE_SIGNING_SECRET);
    }
  });
});
