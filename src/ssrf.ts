import { promises as dnsPromises } from 'node:dns';
import { isIP } from 'node:net';
import Undici from 'undici';
import Address from 'ipaddr.js';
import { CredentialError } from './types.js';
import { validateApiBase } from './credentials.js';

interface VettedAddress {
  address: string;
  family: 4 | 6;
  ttl: number;
}

const vettedAddresses = new Map<string, VettedAddress[]>();

export function isUnsafeAddress(address: string): boolean {
  const family = isIP(address);
  if (family !== 4 && family !== 6) return false;
  const parsed = Address.parse(address);
  const unsafeRanges =
    family === 4
      ? ['unspecified', 'broadcast', 'multicast', 'linkLocal', 'loopback', 'carrierGradeNat', 'private', 'reserved']
      : ['unspecified', 'linkLocal', 'multicast', 'loopback', 'uniqueLocal', 'ipv4Mapped', 'rfc6145', 'rfc6052', '6to4', 'teredo', 'reserved'];
  return unsafeRanges.includes(parsed.range());
}

async function resolveHostname(hostname: string): Promise<VettedAddress[]> {
  const records = await dnsPromises.lookup(hostname, { all: true, verbatim: true });
  const addresses = records.map((record) => ({
    address: record.address,
    family: record.family as 4 | 6,
    ttl: 0,
  }));
  if (addresses.some((address) => isUnsafeAddress(address.address))) {
    throw new CredentialError(`Refusing to call an unsafe Traceless API host: ${hostname}`);
  }
  return addresses;
}

/** Resolve, validate, and pin a Traceless API origin for outbound calls. */
export async function validatePublicApiBase(raw: string): Promise<string> {
  const base = validateApiBase(raw);
  const url = new URL(base);
  const hostname = url.hostname;
  const cached = vettedAddresses.get(hostname);
  if (cached?.length) return base;
  const addresses = await resolveHostname(hostname);
  vettedAddresses.set(hostname, addresses);
  return base;
}

export function resetPublicAddressCache(): void {
  vettedAddresses.clear();
}

const publicAgent = new Undici.Agent({
  connect: {
    lookup: (origin: URL, options: { all: true; verbatim: true }, callback: (error: Error | null, addresses: VettedAddress[]) => void) => {
      const addresses = vettedAddresses.get(origin.hostname);
      if (!addresses?.length) {
        callback(new Error(`No vetted public address is available for ${origin.hostname}`), []);
        return;
      }
      callback(null, addresses);
    },
  } as never,
});

export function publicFetchInit(url: URL, init?: RequestInit): RequestInit {
  return { ...init, dispatcher: publicAgent } as RequestInit;
}
