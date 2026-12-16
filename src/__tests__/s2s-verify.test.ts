import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { verifyS2sHeader } from '../s2s-verify.js';
import { FAKE_S2S_SECRET } from './helpers.js';

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

describe('verifyS2sHeader', () => {
  it('accepts a fresh valid header', () => {
    expect(verifyS2sHeader(mint(FAKE_S2S_SECRET), FAKE_S2S_SECRET)).toBe(true);
  });

  it('rejects empty secret (fail closed)', () => {
    expect(verifyS2sHeader(mint(FAKE_S2S_SECRET), '')).toBe(false);
  });

  it('rejects missing / malformed / wrong / skewed headers', () => {
    expect(verifyS2sHeader(undefined, FAKE_S2S_SECRET)).toBe(false);
    expect(verifyS2sHeader('nope', FAKE_S2S_SECRET)).toBe(false);
    expect(verifyS2sHeader(mint('other-secret-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj'), FAKE_S2S_SECRET)).toBe(false);
    expect(verifyS2sHeader(mint(FAKE_S2S_SECRET, Math.floor(Date.now() / 1000) - 10_000), FAKE_S2S_SECRET)).toBe(false);
  });
});
