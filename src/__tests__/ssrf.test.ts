import { execFileSync } from 'node:child_process';
import { promises as dnsPromises } from 'node:dns';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetch as undiciFetch } from 'undici';
import { CredentialError } from '../types.js';
import {
  holdPublicApiBasePin,
  isUnsafeAddress,
  MAX_VETTED_CACHE_ENTRIES,
  pinnedLookup,
  releasePublicApiBasePin,
  resetPublicAddressCache,
  validatePublicApiBase,
  VETTED_ADDRESS_TTL_MS,
  vettedAddressCacheSize,
} from '../ssrf.js';
import { vettedAddressHoldCountForTests } from '../ssrf-cache.js';
import { createTestPinnedAgent, primeVettedAddresses } from './ssrf-test-helpers.js';

afterEach(() => {
  resetPublicAddressCache();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('SSRF protection', () => {
  it('rejects private, loopback, link-local, CGNAT, and reserved IPv4 literals', async () => {
    await expect(validatePublicApiBase('https://127.0.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://10.0.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://192.168.1.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://169.254.1.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://100.64.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://0.0.0.0')).rejects.toBeInstanceOf(CredentialError);
  });

  it('rejects bracketed IPv6 private, loopback, link-local, ULA, and mapped-v4 URLs via range checks', async () => {
    const cases = [
      'https://[::1]',
      'https://[fe80::1]',
      'https://[fc00::1]',
      'https://[fd12:3456:789a::1]',
      'https://[::ffff:127.0.0.1]',
      'https://[::ffff:10.0.0.1]',
      'https://[ff02::1]',
      'https://[2001:db8::1]',
    ];
    for (const url of cases) {
      const hostname = new URL(url).hostname;
      expect(hostname.startsWith('['), url).toBe(true);
      const bare = hostname.slice(1, -1);
      expect(isUnsafeAddress(bare), bare).toBe(true);
      await expect(validatePublicApiBase(url), url).rejects.toBeInstanceOf(CredentialError);
    }
  });

  it('rejects a hostname that resolves to a private IP', async () => {
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValue([{ address: '192.168.1.10', family: 4 }] as never);
    await expect(validatePublicApiBase('https://internal.example')).rejects.toBeInstanceOf(CredentialError);
    expect(lookup).toHaveBeenCalledWith('internal.example', expect.objectContaining({ all: true }));
  });

  it('caches a vetted pin and skips DNS until TTL expiry', async () => {
    vi.useFakeTimers();
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    await expect(validatePublicApiBase('https://pinning.example')).resolves.toBe('https://pinning.example');
    await expect(validatePublicApiBase('https://pinning.example')).resolves.toBe('https://pinning.example');
    expect(lookup).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(VETTED_ADDRESS_TTL_MS + 1);
    await expect(validatePublicApiBase('https://pinning.example')).resolves.toBe('https://pinning.example');
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('bounds the vetted-address cache size', async () => {
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([
      { address: '8.8.8.8', family: 4 },
    ] as never);

    for (let i = 0; i < MAX_VETTED_CACHE_ENTRIES + 5; i += 1) {
      await validatePublicApiBase(`https://host-${i}.example`);
    }
    expect(vettedAddressCacheSize()).toBe(MAX_VETTED_CACHE_ENTRIES);
    expect(lookup.mock.calls.length).toBe(MAX_VETTED_CACHE_ENTRIES + 5);
  });

  it('allows a public host after DNS resolution', async () => {
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);
    await expect(validatePublicApiBase('https://public.example')).resolves.toBe('https://public.example');
    expect(lookup).toHaveBeenCalledWith('public.example', expect.objectContaining({ all: true }));
  });

  it('pinnedLookup takes a hostname string (not a URL) and fails closed without a pin', async () => {
    const err = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      pinnedLookup('never-vetted.example', { all: true }, (error) => resolve(error));
    });
    expect(err).toBeInstanceOf(Error);
    expect(err?.message).toMatch(/No vetted public address/);
  });

  it('holds a pin through TTL so dial succeeds after preflight even when the wall clock expires', async () => {
    vi.useFakeTimers();
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    const origin = await validatePublicApiBase('https://hold-pin.example');
    expect(lookup).toHaveBeenCalledTimes(1);
    const hostname = holdPublicApiBasePin(origin);
    expect(vettedAddressHoldCountForTests(hostname)).toBe(1);

    // Wall-clock TTL elapses between preflight and dial — held pin must still resolve.
    vi.advanceTimersByTime(VETTED_ADDRESS_TTL_MS + 1);
    const dialOk = await new Promise<{ err: Error | null; address?: string }>((resolve) => {
      pinnedLookup(hostname, { all: false }, (error, address) => {
        resolve({ err: error, address: typeof address === 'string' ? address : undefined });
      });
    });
    expect(dialOk.err).toBeNull();
    expect(dialOk.address).toBe('8.8.8.8');
    expect(lookup).toHaveBeenCalledTimes(1);

    releasePublicApiBasePin(hostname);
    expect(vettedAddressHoldCountForTests(hostname)).toBe(0);

    // After release, the expired entry is reclaimable and dial fails closed.
    const dialFail = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      pinnedLookup(hostname, { all: true }, (error) => resolve(error));
    });
    expect(dialFail?.message).toMatch(/No vetted public address/);
  });

  it('dials the pinned IP with correct SNI/Host and ignores DNS rebinding', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'traceless-ssrf-'));
    const keyPath = join(dir, 'key.pem');
    const certPath = join(dir, 'cert.pem');
    try {
      execFileSync(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'rsa:2048',
          '-keyout',
          keyPath,
          '-out',
          certPath,
          '-days',
          '1',
          '-nodes',
          '-subj',
          '/CN=pin-test.example',
        ],
        { stdio: 'pipe' },
      );

      const seenHosts: string[] = [];
      const seenSni: string[] = [];
      const server: Server = createServer(
        { key: readFileSync(keyPath), cert: readFileSync(certPath) },
        (req, res) => {
          const tlsSocket = req.socket as TLSSocket;
          const sni = typeof tlsSocket.servername === 'string' ? tlsSocket.servername : '';
          seenHosts.push(String(req.headers.host ?? ''));
          seenSni.push(sni);
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ ok: true, host: req.headers.host, sni }));
        },
      );
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('expected TCP address');
      const { port } = address;

      // Test helper primes loopback for the local TLS listener (not exported from production ssrf.ts).
      primeVettedAddresses('pin-test.example', [{ address: '127.0.0.1', family: 4 }]);

      const dnsLookup = vi
        .spyOn(dnsPromises, 'lookup')
        .mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);
      await expect(validatePublicApiBase('https://pin-test.example')).resolves.toBe('https://pin-test.example');
      expect(dnsLookup).not.toHaveBeenCalled();

      const pinned = await new Promise<unknown>((resolve, reject) => {
        pinnedLookup('pin-test.example', { all: true }, (err, addresses) => {
          if (err) reject(err);
          else resolve(addresses);
        });
      });
      expect(pinned).toEqual([{ address: '127.0.0.1', family: 4 }]);

      const agent = createTestPinnedAgent();
      try {
        const res = await undiciFetch(`https://pin-test.example:${port}/secret-path`, {
          dispatcher: agent,
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as { host: string; sni: string };
        expect(body.host).toBe(`pin-test.example:${port}`);
        expect(body.sni).toBe('pin-test.example');
        expect(seenHosts).toEqual([`pin-test.example:${port}`]);
        expect(seenSni).toEqual(['pin-test.example']);

        await expect(
          undiciFetch(`https://rebinding.example:${port}/`, { dispatcher: agent }),
        ).rejects.toThrow(/No vetted public address|fetch failed/i);
      } finally {
        await agent.close();
        await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
