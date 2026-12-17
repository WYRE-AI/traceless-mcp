import { execFileSync } from 'node:child_process';
import { promises as dnsPromises } from 'node:dns';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer, type Server } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetch as undiciFetch } from 'undici';
import { CredentialError, TracelessApiError } from '../types.js';
import {
  holdPublicApiBasePin,
  inFlightDnsLookupCountForTests,
  isUnsafeAddress,
  MAX_HELD_PIN_ENTRIES,
  MAX_ORG_HELD_PINS,
  MAX_VETTED_CACHE_ENTRIES,
  pinnedLookup,
  publicFetch,
  releasePublicApiBasePin,
  resetPublicAddressCache,
  validatePublicApiBase,
  VETTED_ADDRESS_TTL_MS,
  vettedAddressCacheSize,
} from '../ssrf.js';
import {
  heldPinHostnamesForTests,
  heldPinMapSizeForTests,
  orgHeldPinCountForTests,
  vettedAddressHoldCountForTests,
  type PinHold,
} from '../ssrf-cache.js';
import { FAKE_ORG_UUID } from './helpers.js';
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
    const hold = holdPublicApiBasePin(origin, FAKE_ORG_UUID);
    expect(vettedAddressHoldCountForTests(hold.hostname)).toBe(1);

    // Wall-clock TTL elapses between preflight and dial — held pin must still resolve.
    vi.advanceTimersByTime(VETTED_ADDRESS_TTL_MS + 1);
    const dialOk = await new Promise<{ err: Error | null; address?: string }>((resolve) => {
      pinnedLookup(hold.hostname, { all: false }, (error, address) => {
        resolve({ err: error, address: typeof address === 'string' ? address : undefined });
      });
    });
    expect(dialOk.err).toBeNull();
    expect(dialOk.address).toBe('8.8.8.8');
    expect(lookup).toHaveBeenCalledTimes(1);

    releasePublicApiBasePin(hold);
    expect(vettedAddressHoldCountForTests(hold.hostname)).toBe(0);

    // After release, the expired entry is reclaimable and dial fails closed.
    const dialFail = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      pinnedLookup(hold.hostname, { all: true }, (error) => resolve(error));
    });
    expect(dialFail?.message).toMatch(/No vetted public address/);
  });

  it('single-flights concurrent DNS lookups for the same hostname', async () => {
    let release!: (value: { address: string; family: number }[]) => void;
    const pending = new Promise<{ address: string; family: number }[]>((resolve) => {
      release = resolve;
    });
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockImplementation(() => pending as never);

    const a = validatePublicApiBase('https://single-flight.example');
    const b = validatePublicApiBase('https://single-flight.example');
    await Promise.resolve();
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(inFlightDnsLookupCountForTests()).toBe(1);

    release([{ address: '8.8.8.8', family: 4 }]);
    await expect(Promise.all([a, b])).resolves.toEqual([
      'https://single-flight.example',
      'https://single-flight.example',
    ]);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(inFlightDnsLookupCountForTests()).toBe(0);
  });

  it('abandons an in-flight DNS lookup when waiters abort so a late result does not populate the cache', async () => {
    let releaseDns!: (value: { address: string; family: number }[]) => void;
    const pending = new Promise<{ address: string; family: number }[]>((resolve) => {
      releaseDns = resolve;
    });
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockImplementation(() => pending as never);

    const ac = new AbortController();
    const abandoned = validatePublicApiBase('https://abandon-dns.example', ac.signal);
    await Promise.resolve();
    expect(inFlightDnsLookupCountForTests()).toBe(1);
    ac.abort();
    await expect(abandoned).rejects.toThrow(/aborted/i);
    expect(inFlightDnsLookupCountForTests()).toBe(0);

    // Late DNS completion must not write the shared cache.
    releaseDns([{ address: '8.8.8.8', family: 4 }]);
    await Promise.resolve();
    expect(vettedAddressCacheSize()).toBe(0);

    // A later validate starts a fresh lookup.
    lookup.mockResolvedValue([{ address: '1.1.1.1', family: 4 }] as never);
    await expect(validatePublicApiBase('https://abandon-dns.example')).resolves.toBe(
      'https://abandon-dns.example',
    );
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('re-validates after TTL even while an older hold is still in flight (no stale reuse)', async () => {
    vi.useFakeTimers();
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValueOnce([{ address: '8.8.8.8', family: 4 }] as never)
      .mockResolvedValueOnce([{ address: '1.1.1.1', family: 4 }] as never);

    await validatePublicApiBase('https://ttl-reuse.example');
    const oldHold = holdPublicApiBasePin('https://ttl-reuse.example', FAKE_ORG_UUID);
    expect(oldHold.addresses[0].address).toBe('8.8.8.8');

    vi.advanceTimersByTime(VETTED_ADDRESS_TTL_MS + 1);
    // Preflight must not reuse the held snapshot past TTL.
    await expect(validatePublicApiBase('https://ttl-reuse.example')).resolves.toBe(
      'https://ttl-reuse.example',
    );
    expect(lookup).toHaveBeenCalledTimes(2);

    const newHold = holdPublicApiBasePin('https://ttl-reuse.example', FAKE_ORG_UUID);
    expect(newHold.addresses[0].address).toBe('1.1.1.1');
    expect(newHold.generationId).not.toBe(oldHold.generationId);
    // Older in-flight hold keeps its original pin.
    expect(oldHold.addresses[0].address).toBe('8.8.8.8');
    expect(vettedAddressHoldCountForTests('ttl-reuse.example')).toBe(2);

    releasePublicApiBasePin(oldHold);
    releasePublicApiBasePin(newHold);
  });

  it('throws preDispatch TracelessApiError when the pin is missing at hold time', async () => {
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    const origin = await validatePublicApiBase('https://hold-miss.example');
    expect(lookup).toHaveBeenCalledTimes(1);
    // Simulate expiry/eviction between preflight and hold.
    resetPublicAddressCache();

    let caught: unknown;
    try {
      holdPublicApiBasePin(origin, FAKE_ORG_UUID);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TracelessApiError);
    expect((caught as TracelessApiError).preDispatch).toBe(true);
    expect((caught as Error).message).toMatch(/no pin for hold-miss\.example/i);
  });

  it('keeps held pins in a separate map so one tenant saturating cannot block another tenant validate', async () => {
    vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    const orgA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const orgB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const holdsA: PinHold[] = [];

    // Saturate org A's concurrent hold budget with distinct hostnames.
    for (let i = 0; i < MAX_ORG_HELD_PINS; i += 1) {
      const host = `sat-a-${i}.example`;
      await validatePublicApiBase(`https://${host}`);
      holdsA.push(holdPublicApiBasePin(`https://${host}`, orgA));
    }
    expect(orgHeldPinCountForTests(orgA)).toBe(MAX_ORG_HELD_PINS);
    expect(heldPinMapSizeForTests()).toBe(MAX_ORG_HELD_PINS);

    // Org A's next hold fails pre-dispatch (tenant-local only).
    await validatePublicApiBase('https://sat-a-overflow.example');
    let capped: unknown;
    try {
      holdPublicApiBasePin('https://sat-a-overflow.example', orgA);
    } catch (err) {
      capped = err;
    }
    expect(capped).toBeInstanceOf(TracelessApiError);
    expect((capped as TracelessApiError).preDispatch).toBe(true);
    expect((capped as Error).message).toMatch(/concurrent.*pin holds|organization/i);

    // Fill the shared cache past capacity while A's pins remain held — eviction must
    // still succeed because holds live outside the shared cache (WYREAI-2258).
    for (let i = 0; i < MAX_VETTED_CACHE_ENTRIES + 5; i += 1) {
      await validatePublicApiBase(`https://cache-churn-${i}.example`);
    }
    expect(vettedAddressCacheSize()).toBe(MAX_VETTED_CACHE_ENTRIES);

    // Org B validates and holds a brand-new hostname despite A's saturation + cache churn.
    await expect(validatePublicApiBase('https://org-b-new-host.example')).resolves.toBe(
      'https://org-b-new-host.example',
    );
    const holdB = holdPublicApiBasePin('https://org-b-new-host.example', orgB);
    expect(orgHeldPinCountForTests(orgB)).toBe(1);

    // A's held pins still dial after the shared cache was churned.
    const dialA = await new Promise<{ err: Error | null; address?: string }>((resolve) => {
      pinnedLookup(holdsA[0].hostname, { all: false }, (error, address) => {
        resolve({ err: error, address: typeof address === 'string' ? address : undefined });
      });
    });
    expect(dialA.err).toBeNull();
    expect(dialA.address).toBe('8.8.8.8');

    releasePublicApiBasePin(holdB);
    for (const h of holdsA) releasePublicApiBasePin(h);
    expect(orgHeldPinCountForTests(orgA)).toBe(0);
    expect(heldPinMapSizeForTests()).toBe(0);
  });

  it('does not let a full held-pin map block shared-cache validation for a new hostname', async () => {
    vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    const holds: PinHold[] = [];
    const orgsNeeded = Math.ceil(MAX_HELD_PIN_ENTRIES / MAX_ORG_HELD_PINS);
    let hostIndex = 0;
    for (let o = 0; o < orgsNeeded; o += 1) {
      const org = `00000000-0000-4000-8000-${String(o).padStart(12, '0')}`;
      for (let i = 0; i < MAX_ORG_HELD_PINS && hostIndex < MAX_HELD_PIN_ENTRIES; i += 1) {
        const host = `held-full-${hostIndex}.example`;
        hostIndex += 1;
        await validatePublicApiBase(`https://${host}`);
        holds.push(holdPublicApiBasePin(`https://${host}`, org));
      }
    }
    expect(heldPinMapSizeForTests()).toBe(MAX_HELD_PIN_ENTRIES);

    // Shared cache write path must not throw; new hostname validation succeeds.
    await expect(validatePublicApiBase('https://after-held-full.example')).resolves.toBe(
      'https://after-held-full.example',
    );

    for (const h of holds) releasePublicApiBasePin(h);
  });

  it('full held-pin map overflow leaves size and keys unchanged (no empty-list leak)', async () => {
    vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);

    const holds: PinHold[] = [];
    const orgsNeeded = Math.ceil(MAX_HELD_PIN_ENTRIES / MAX_ORG_HELD_PINS);
    let hostIndex = 0;
    for (let o = 0; o < orgsNeeded; o += 1) {
      const org = `00000000-0000-4000-8000-${String(o).padStart(12, '0')}`;
      for (let i = 0; i < MAX_ORG_HELD_PINS && hostIndex < MAX_HELD_PIN_ENTRIES; i += 1) {
        const host = `held-cap-${hostIndex}.example`;
        hostIndex += 1;
        await validatePublicApiBase(`https://${host}`);
        holds.push(holdPublicApiBasePin(`https://${host}`, org));
      }
    }
    expect(heldPinMapSizeForTests()).toBe(MAX_HELD_PIN_ENTRIES);
    const keysBefore = heldPinHostnamesForTests();
    expect(keysBefore).toHaveLength(MAX_HELD_PIN_ENTRIES);
    expect(keysBefore).not.toContain('held-cap-overflow.example');

    // Fresh cache entry for a new hostname, then hold must fail without mutating the map.
    await validatePublicApiBase('https://held-cap-overflow.example');
    const overflowOrg = `00000000-0000-4000-8000-${String(orgsNeeded).padStart(12, '0')}`;
    let capped: unknown;
    try {
      holdPublicApiBasePin('https://held-cap-overflow.example', overflowOrg);
    } catch (err) {
      capped = err;
    }
    expect(capped).toBeInstanceOf(TracelessApiError);
    expect((capped as TracelessApiError).preDispatch).toBe(true);
    expect((capped as Error).message).toMatch(/pin hold map is at capacity/i);

    expect(heldPinMapSizeForTests()).toBe(MAX_HELD_PIN_ENTRIES);
    expect(heldPinHostnamesForTests()).toEqual(keysBefore);
    expect(heldPinHostnamesForTests()).not.toContain('held-cap-overflow.example');
    expect(orgHeldPinCountForTests(overflowOrg)).toBe(0);

    for (const h of holds) releasePublicApiBasePin(h);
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

  it('publicFetch with a pin returns before a >256KB body is drained (WYREAI-2259)', async () => {
    const bodyBytes = 300 * 1024;
    const chunkSize = 8 * 1024;
    const server = createHttpServer((_req, res) => {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(bodyBytes),
      });
      let sent = 0;
      const writeNext = (): void => {
        if (sent >= bodyBytes) {
          res.end();
          return;
        }
        const n = Math.min(chunkSize, bodyBytes - sent);
        const ok = res.write(Buffer.alloc(n, 0x61));
        sent += n;
        if (!ok) {
          res.once('drain', writeNext);
          return;
        }
        // Yield so the client can observe headers before the body finishes.
        setImmediate(writeNext);
      };
      writeNext();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('expected TCP address');
    const { port } = address;

    const pin = [{ address: '127.0.0.1', family: 4 as const }];
    try {
      const started = Date.now();
      // With `await agent.close()` in finally, this hangs until the 30s abort
      // because close waits on the unread body (WYREAI-2259).
      const res = await publicFetch(`http://127.0.0.1:${port}/large`, { method: 'GET' }, pin);
      const headerMs = Date.now() - started;
      expect(headerMs).toBeLessThan(5_000);
      expect(res.status).toBe(200);

      const buf = Buffer.from(await res.arrayBuffer());
      expect(buf.byteLength).toBe(bodyBytes);
      expect(Date.now() - started).toBeLessThan(10_000);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    }
  });
});
