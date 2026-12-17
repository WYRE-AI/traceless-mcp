/**
 * Test-only SSRF helpers. Never imported from production code.
 * TLS verification is disabled here so local self-signed listeners can prove dial pinning.
 */
import { Agent } from 'undici';
import { normalizeHostname, pinnedLookup, type VettedAddress } from '../ssrf.js';
import { writeVettedAddressCache } from '../ssrf-cache.js';

/** Install a dial-time pin without DNS (for local TLS pin/SNI tests). */
export function primeVettedAddresses(hostname: string, addresses: VettedAddress[]): void {
  writeVettedAddressCache(normalizeHostname(hostname), addresses);
}

/** Agent that uses production pinnedLookup but accepts self-signed certs. */
export function createTestPinnedAgent(): Agent {
  return new Agent({
    connect: {
      lookup: pinnedLookup,
      rejectUnauthorized: false,
    },
  });
}
