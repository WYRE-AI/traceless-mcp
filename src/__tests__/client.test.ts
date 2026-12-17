import { promises as dnsPromises } from 'node:dns';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildUrl,
  encodePathSegment,
  mfaPoll,
  passwordGenerate,
  runWithAbortSignal,
  runWithCredentials,
  tracelessRequest,
} from '../client.js';
import { __setSignRequestForTests } from '../signing.js';
import { inFlightDnsLookupCountForTests, isLocalPinRefusal, resetPublicAddressCache } from '../ssrf.js';
import { ArgumentError, TracelessApiError } from '../types.js';
import { FAKE_API_BASE, FAKE_CREDS, FAKE_ORG_UUID, jsonResponse, mockUpstream } from './helpers.js';

afterEach(() => {
  __setSignRequestForTests(null);
  resetPublicAddressCache();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe('buildUrl / path encoding', () => {
  it('keeps requests on the configured origin and /api/v1 paths', () => {
    const url = buildUrl(FAKE_API_BASE, `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx1`);
    expect(url.origin).toBe(FAKE_API_BASE);
    expect(url.pathname).toBe(`/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx1`);
    expect(() => buildUrl(FAKE_API_BASE, '/v1/mfa/x')).toThrow(ArgumentError);
    expect(() => encodePathSegment('../etc/passwd', 'transaction_id')).toThrow(ArgumentError);
  });
});

describe('tracelessRequest signing', () => {
  it('reaches fetch with default no-op signing (v1.3 does not require signatures on MFA routes)', async () => {
    vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);
    const { calls, fetchMock } = mockUpstream([
      () => jsonResponse({ success: true, status: 'ok', message: 'pending', mfa_status: 'PENDING' }),
    ]);
    await runWithCredentials(
      { ...FAKE_CREDS, apiBase: 'https://sign-noop.example' },
      () => tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx1` }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(calls[0].url.hostname).toBe('sign-noop.example');
    expect(calls[0].headers['x-test-signature']).toBeUndefined();
  });
});

describe('tracelessRequest DNS timeout', () => {
  it('aborts hung DNS validation using the request timeout before signing', async () => {
    vi.stubEnv('TRACELESS_REQUEST_TIMEOUT_MS', '50');
    resetPublicAddressCache();
    vi.spyOn(dnsPromises, 'lookup').mockImplementation(
      () =>
        new Promise(() => {
          /* hang forever */
        }) as Promise<never>,
    );
    __setSignRequestForTests(() => {
      throw new Error('signRequest must not run when DNS is hung');
    });
    const { fetchMock } = mockUpstream();

    await expect(
      runWithCredentials(
        { ...FAKE_CREDS, apiBase: 'https://hung-dns.example' },
        () => tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx1` }),
      ),
    ).rejects.toBeInstanceOf(TracelessApiError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('fails closed when the abort signal is already aborted without starting DNS', async () => {
    resetPublicAddressCache();
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockImplementation(
      () =>
        new Promise(() => {
          /* must not run */
        }) as Promise<never>,
    );
    const controller = new AbortController();
    controller.abort();

    const pending = runWithCredentials(
      { ...FAKE_CREDS, apiBase: 'https://already-aborted.example' },
      () =>
        runWithAbortSignal(controller.signal, () =>
          tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx1` }),
        ),
    );
    await expect(pending).rejects.toBeInstanceOf(TracelessApiError);
    expect(lookup).not.toHaveBeenCalled();
    expect(inFlightDnsLookupCountForTests()).toBe(0);
  });
});

describe('tracelessRequest local pin refusal', () => {
  it('classifies dial-time pin miss as preDispatch (request not sent)', async () => {
    __setSignRequestForTests(() => ({}));
    const pinMiss = Object.assign(new Error('No vetted public address is available for expired.example'), {
      code: 'ENOTFOUND',
    });
    expect(isLocalPinRefusal(pinMiss)).toBe(true);
    mockUpstream([
      () => {
        throw pinMiss;
      },
    ]);

    let caught: unknown;
    try {
      await runWithCredentials(FAKE_CREDS, () =>
        tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx-pin` }),
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TracelessApiError);
    expect((caught as TracelessApiError).preDispatch).toBe(true);
    expect((caught as Error).message).toMatch(/pin is unavailable|not sent/i);
  });

  it('classifies a pin refusal nested in cause as preDispatch', async () => {
    __setSignRequestForTests(() => ({}));
    const pinMiss = Object.assign(new Error('No vetted public address is available for expired.example'), {
      code: 'ENOTFOUND',
    });
    mockUpstream([
      () => {
        throw new TypeError('fetch failed', { cause: pinMiss });
      },
    ]);

    let caught: unknown;
    try {
      await runWithCredentials(FAKE_CREDS, () =>
        tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx-pin-nested` }),
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TracelessApiError);
    expect((caught as TracelessApiError).preDispatch).toBe(true);
  });

  it('does not classify an unrelated network error as preDispatch', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      () => {
        throw new TypeError('fetch failed', {
          cause: Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }),
        });
      },
    ]);

    let caught: unknown;
    try {
      await runWithCredentials(FAKE_CREDS, () =>
        tracelessRequest({ method: 'GET', path: `/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx-net` }),
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TracelessApiError);
    expect((caught as TracelessApiError).preDispatch).toBe(false);
  });
});

describe('tracelessRequest with mocked signing', () => {
  it('GETs MFA poll and POSTs password generate against mocked upstream', async () => {
    __setSignRequestForTests(() => ({ 'X-Test-Signature': 'test' }));
    const { calls } = mockUpstream([
      (call) => {
        if (call.method === 'GET' && call.url.pathname.endsWith('/poll/tx-abc')) {
          return jsonResponse({ success: true, mfa_status: 'PENDING' });
        }
        if (call.method === 'POST' && call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({
            success: true,
            password: 'generated-password-not-for-logs',
            password_type: 'traceless_simple',
          });
        }
        return undefined;
      },
    ]);

    const poll = await runWithCredentials(FAKE_CREDS, () => mfaPoll(FAKE_ORG_UUID, 'tx-abc'));
    expect(poll).toEqual({ success: true, mfa_status: 'PENDING' });

    const pw = await runWithCredentials(FAKE_CREDS, () =>
      passwordGenerate(FAKE_ORG_UUID, { password_type: 'traceless_simple' }),
    );
    expect(pw).toMatchObject({ success: true, password_type: 'traceless_simple' });

    expect(calls).toHaveLength(2);
    expect(calls[0].method).toBe('GET');
    expect(calls[0].redirect).toBe('manual');
    expect(calls[0].headers['x-test-signature']).toBe('test');
    expect(calls[1].method).toBe('POST');
    expect(JSON.parse(String(calls[1].body))).toEqual({ password_type: 'traceless_simple' });
  });
});
