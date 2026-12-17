import { describe, expect, it } from 'vitest';
import { validateApiBase, validateCredentials, validateOrgUuid, validateSigningSecret } from '../credentials.js';
import { CredentialError } from '../types.js';
import { FAKE_API_BASE, FAKE_ORG_UUID, FAKE_SIGNING_SECRET } from './helpers.js';

describe('credential validation', () => {
  it('accepts well-formed credentials', () => {
    expect(validateCredentials({ orgUuid: FAKE_ORG_UUID, signingSecret: FAKE_SIGNING_SECRET, apiBase: FAKE_API_BASE })).toEqual({
      orgUuid: FAKE_ORG_UUID,
      signingSecret: FAKE_SIGNING_SECRET,
      apiBase: FAKE_API_BASE,
    });
  });

  it('requires api base with no default host guess', () => {
    expect(() => validateApiBase('')).toThrow(CredentialError);
    expect(() => validateApiBase('')).toThrow(/no default host/i);
    expect(() => validateApiBase('http://insecure.example')).toThrow(/https/i);
    expect(() => validateApiBase('https://host.example/api/v1')).toThrow(/origin only/i);
    expect(validateApiBase('https://host.example/')).toBe('https://host.example');
  });

  it('rejects empty or unsafe secrets without echoing them', () => {
    expect(() => validateSigningSecret('')).toThrow(/required/i);
    expect(() => validateSigningSecret('has space')).toThrow(/invalid characters/i);
    try {
      validateSigningSecret('bad secret value');
    } catch (err) {
      expect((err as Error).message).not.toContain('bad secret');
    }
  });

  it('rejects empty org uuid', () => {
    expect(() => validateOrgUuid('')).toThrow(/required/i);
  });

  it('accepts only RFC 4122 UUIDs and normalises to lowercase', () => {
    expect(validateOrgUuid('AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA')).toBe(
      'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    );
    expect(() => validateOrgUuid('not-a-uuid-token-at-all')).toThrow(/RFC 4122/i);
    expect(() => validateOrgUuid('11111111-2222-6333-8444-555555555555')).toThrow(/RFC 4122/i); // version 6
    expect(() => validateOrgUuid('11111111-2222-4333-c444-555555555555')).toThrow(/RFC 4122/i); // bad variant
    try {
      validateOrgUuid('opaque-org-token-xxxxxxxx');
    } catch (err) {
      expect(err).toBeInstanceOf(CredentialError);
      expect((err as CredentialError).statusCode).toBe(400);
    }
  });
});
