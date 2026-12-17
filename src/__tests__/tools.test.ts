import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runWithCredentials } from '../client.js';
import { ALL_TIERS, DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import {
  MFA_MAX_FAILED_ATTEMPTS,
  MFA_ORG_MAX_FAILED_ATTEMPTS,
  mfaLockoutSnapshotForTests,
  mfaOrgBudgetSnapshotForTests,
  resetMfaLockoutForTests,
} from '../mfa-lockout.js';
import { __setSignRequestForTests } from '../signing.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs, resetToolsets } from '../tools/index.js';
import { logger } from '../utils/logger.js';
import {
  always,
  FAKE_CREDS,
  FAKE_ORG_UUID,
  FAKE_SIGNING_SECRET,
  jsonResponse,
  mockUpstream,
  textOf,
  TOOL_COUNT,
} from './helpers.js';

afterEach(() => {
  __setSignRequestForTests(null);
  resetToolsets();
  resetMfaLockoutForTests();
  vi.restoreAllMocks();
});

describe('tool catalog', () => {
  it(`exposes exactly ${TOOL_COUNT} tools with unique traceless_* names`, () => {
    expect(ALL_TOOL_DEFS).toHaveLength(TOOL_COUNT);
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const n of names) expect(n).toMatch(/^traceless_[a-z_]+$/);
  });

  it('assigns admin at runtime for every tool (Jev jev-latest)', () => {
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tier, d.tool.name).toBe('admin');
    }
  });

  it('records classified-jev admin ratings in tool-tiers.json', () => {
    const tiers = JSON.parse(readFileSync(new URL('../../tool-tiers.json', import.meta.url), 'utf8')) as {
      status: string;
      model: string;
      classifiedAt: string;
      tools: Array<{ name: string; tier: string; runtimeTier: string; confidence?: number }>;
    };
    expect(tiers.status).toBe('classified-jev');
    expect(tiers.model).toBe('jev-latest');
    expect(tiers.classifiedAt).toBe('2026-12-16');
    expect(tiers.tools).toHaveLength(TOOL_COUNT);
    for (const t of tiers.tools) {
      expect(t.tier).toBe('admin');
      expect(t.runtimeTier).toBe('admin');
    }
    const poll = tiers.tools.find((t) => t.name === 'traceless_mfa_poll');
    expect(poll?.confidence).toBe(0.38);
    const catalogNames = new Set(ALL_TOOL_DEFS.map((d) => d.tool.name));
    for (const t of tiers.tools) expect(catalogNames.has(t.name)).toBe(true);
  });

  it('defaults to admin and never widens via the tier header', () => {
    expect([...DEFAULT_TIERS]).toEqual(['admin']);
    expect([...ALL_TIERS]).toEqual(['read', 'write', 'admin']);
    const configured = parseToolTiers(undefined);
    expect([...narrowTiers(configured, 'read')]).toEqual([]);
    expect([...narrowTiers(configured, 'admin')]).toEqual(['admin']);
    expect(buildToolset(narrowTiers(configured, 'read')).tools).toEqual([]);
    expect(buildToolset(configured).tools).toHaveLength(TOOL_COUNT);
  });

  it('every input schema is closed', () => {
    for (const d of ALL_TOOL_DEFS) expect(d.tool.inputSchema.additionalProperties, d.tool.name).toBe(false);
  });

  it('drops undeclared arguments before the handler runs', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'traceless_mfa_poll')!.tool;
    expect(pickDeclaredArgs(tool, { transaction_id: 'tx', apiBase: 'https://evil.example' })).toEqual({
      transaction_id: 'tx',
    });
  });
});

describe('tool dispatch against mocked upstream', () => {
  it('surfaces the signing blocker clearly when signing is unimplemented', async () => {
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_poll', { transaction_id: 'tx1' }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/signing is not implemented/i);
    expect(textOf(res)).not.toContain(FAKE_SIGNING_SECRET);
  });

  it('polls MFA when signing is stubbed', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      always((call) => {
        expect(call.method).toBe('GET');
        expect(call.url.pathname).toBe(`/api/v1/mfa/${FAKE_ORG_UUID}/poll/tx-1`);
        return jsonResponse({ success: true, mfa_status: 'COMPLETE' });
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_poll', { transaction_id: 'tx-1' }),
    );
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toContain('COMPLETE');
  });

  it('requires a recipient before generating a password Trace', async () => {
    __setSignRequestForTests(() => ({}));
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', { password_type: 'traceless_strong' }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/recipient_email or recipient_phone is required/i);
  });

  it('rejects an empty generated password before creating a Trace', async () => {
    __setSignRequestForTests(() => ({}));
    const { calls } = mockUpstream([
      (call) => {
        if (call.method === 'POST' && call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, password: '', password_type: 'traceless_strong' });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_strong',
        recipient_email: 'user@example.com',
      }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/empty password/i);
    expect(calls).toHaveLength(1);
  });

  it('delivers generated passwords through a short-lived Trace without returning secrets', async () => {
    __setSignRequestForTests(() => ({}));
    const infoSpy = vi.spyOn(logger, 'info');
    const { calls } = mockUpstream([
      (call) => {
        if (call.method === 'POST' && call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, password: 'SuperSecretPass1!', password_type: 'traceless_strong' });
        }
        if (call.method === 'POST' && call.url.pathname.includes(`/trace/${FAKE_ORG_UUID}`)) {
          return jsonResponse({
            success: true,
            delivery_status: 'delivered',
            transaction_id: 'trace-secret-deliveries-1',
            trace_url: 'https://trace.example/bearer-must-not-leak',
          });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_strong',
        recipient_email: 'user@example.com',
        passphrase: 'OutOfBandPassphrase!',
      }),
    );
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toContain('delivered');
    expect(textOf(res)).toContain('trace-secret-deliveries-1');
    expect(textOf(res)).toContain('900');
    expect(textOf(res)).not.toContain('SuperSecretPass1!');
    expect(textOf(res)).not.toContain('OutOfBandPassphrase!');
    expect(textOf(res)).not.toContain('bearer-must-not-leak');
    expect(infoSpy).toHaveBeenCalledWith('Tool call succeeded', expect.objectContaining({ tool: 'traceless_password_generate' }));
    expect(JSON.stringify(infoSpy.mock.calls)).not.toContain('SuperSecretPass1!');
    expect(calls.map((call) => call.url.pathname)).toEqual([
      `/api/v1/password/${FAKE_ORG_UUID}`,
      `/api/v1/trace/${FAKE_ORG_UUID}`,
    ]);
    const traceBody = JSON.parse(String(calls[1].body)) as Record<string, unknown>;
    expect(traceBody).toEqual({
      payload: 'SuperSecretPass1!',
      recipient_email: 'user@example.com',
      passphrase: 'OutOfBandPassphrase!',
      send_to_user: true,
      ttl: 900,
    });
    expect(traceBody).not.toHaveProperty('max_views');
  });

  it('omits passphrase from the Trace body when the caller does not supply one', async () => {
    __setSignRequestForTests(() => ({}));
    const { calls } = mockUpstream([
      (call) => {
        if (call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, password: 'NoPassphrasePass1!', password_type: 'traceless_simple' });
        }
        if (call.url.pathname.includes(`/trace/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, transaction_id: 'tx-no-pass' });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_simple',
        recipient_phone: '+15551234567',
      }),
    );
    expect(res.isError).toBeFalsy();
    expect(JSON.parse(String(calls[1].body))).toEqual({
      payload: 'NoPassphrasePass1!',
      recipient_phone: '+15551234567',
      send_to_user: true,
      ttl: 900,
    });
  });

  it('reports real Trace delivery status instead of always delivered', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      (call) => {
        if (call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, password: 'AnotherSecretPass2!', password_type: 'traceless_simple' });
        }
        if (call.url.pathname.includes(`/trace/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, delivery_status: 'queued', transaction_id: 'trace-queued-1' });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_simple',
        recipient_phone: '+15551234567',
      }),
    );
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toContain('queued');
    expect(textOf(res)).not.toContain('AnotherSecretPass2!');
  });

  it('locks MFA complete after too many failed PIN attempts and keeps vendor status', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      always(
        () =>
          new Response(JSON.stringify({ message: 'Invalid PIN' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
          }),
      ),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS - 1; i += 1) {
      const res = await runWithCredentials(FAKE_CREDS, () =>
        toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-lock', mfa_pin: '111111' }),
      );
      expect(res.isError).toBe(true);
      expect(textOf(res)).toContain('Invalid PIN');
      expect(textOf(res)).toContain('(HTTP 400)');
    }
    const locked = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-lock', mfa_pin: '111111' }),
    );
    expect(locked.isError).toBe(true);
    expect(textOf(locked)).toMatch(/locked/i);
    expect(textOf(locked)).toContain('(HTTP 400)');

    const stillLocked = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-lock', mfa_pin: '222222' }),
    );
    expect(stillLocked.isError).toBe(true);
    expect(textOf(stillLocked)).toMatch(/locked/i);
    // Locally blocked — no new vendor call, so no vendor status required.
    expect(textOf(stillLocked)).not.toContain('(HTTP 400)');
  });

  it('counts HTTP 200 success:false MFA completions once toward the lockout', async () => {
    __setSignRequestForTests(() => ({}));
    let vendorCalls = 0;
    mockUpstream([
      always(() => {
        vendorCalls += 1;
        return jsonResponse({ success: false, message: 'PIN rejected' });
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    for (let i = 0; i < MFA_MAX_FAILED_ATTEMPTS; i += 1) {
      const res = await runWithCredentials(FAKE_CREDS, () =>
        toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-false', mfa_pin: '333333' }),
      );
      expect(res.isError).toBe(true);
    }
    expect(vendorCalls).toBe(MFA_MAX_FAILED_ATTEMPTS);
    const blocked = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-false', mfa_pin: '333333' }),
    );
    expect(blocked.isError).toBe(true);
    expect(textOf(blocked)).toMatch(/locked/i);
    expect(vendorCalls).toBe(MFA_MAX_FAILED_ATTEMPTS);
  });

  it('does not count dial-time local pin refusal toward MFA lockout', async () => {
    __setSignRequestForTests(() => ({}));
    const pinMiss = Object.assign(new Error('No vetted public address is available for 8.8.8.8'), {
      code: 'ENOTFOUND',
    });
    mockUpstream([
      always(() => {
        throw pinMiss;
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    for (let i = 0; i < 5; i += 1) {
      const res = await runWithCredentials(FAKE_CREDS, () =>
        toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-pin-miss', mfa_pin: '444444' }),
      );
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/pin is unavailable|not sent/i);
    }
    expect(mfaLockoutSnapshotForTests(FAKE_ORG_UUID, 'tx-pin-miss')).toBeUndefined();
    expect(mfaOrgBudgetSnapshotForTests(FAKE_ORG_UUID)?.failures ?? 0).toBe(0);
  });

  it('does not count confirmed 401/403 credential failures toward MFA lockout', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      always(
        () =>
          new Response(JSON.stringify({ message: 'unauthorized' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          }),
      ),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    for (let i = 0; i < MFA_ORG_MAX_FAILED_ATTEMPTS; i += 1) {
      const res = await runWithCredentials(FAKE_CREDS, () =>
        toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-auth', mfa_pin: '555555' }),
      );
      expect(res.isError).toBe(true);
    }
    expect(mfaLockoutSnapshotForTests(FAKE_ORG_UUID, 'tx-auth')).toBeUndefined();
    expect(mfaOrgBudgetSnapshotForTests(FAKE_ORG_UUID)?.failures ?? 0).toBe(0);
  });

  it('counts non-credential 4xx and post-dispatch timeouts toward MFA lockout', async () => {
    __setSignRequestForTests(() => ({}));
    let n = 0;
    mockUpstream([
      always(() => {
        n += 1;
        if (n === 1) {
          return new Response(JSON.stringify({ message: 'not found' }), {
            status: 404,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (n === 2) {
          return new Response(JSON.stringify({ message: 'conflict' }), {
            status: 409,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return Promise.reject(new Error('socket hang up'));
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    for (let i = 0; i < 3; i += 1) {
      const res = await runWithCredentials(FAKE_CREDS, () =>
        toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-4xx', mfa_pin: '666666' }),
      );
      expect(res.isError).toBe(true);
    }
    expect(mfaOrgBudgetSnapshotForTests(FAKE_ORG_UUID)?.failures).toBe(3);
    expect(mfaLockoutSnapshotForTests(FAKE_ORG_UUID, 'tx-4xx')?.failures).toBe(3);
  });

  it('counts caller abort after the request is sent as an MFA failure', async () => {
    __setSignRequestForTests(() => ({}));
    let fetchStarted = 0;
    let abortedBranch = 0;
    mockUpstream([
      always(async (call) => {
        fetchStarted += 1;
        const signal = call.signal;
        await new Promise<void>((resolve, reject) => {
          if (!signal) {
            reject(new Error('expected AbortSignal on upstream fetch'));
            return;
          }
          if (signal.aborted) {
            abortedBranch += 1;
            reject(new DOMException('The operation was aborted.', 'AbortError'));
            return;
          }
          const onAbort = (): void => {
            clearTimeout(timer);
            abortedBranch += 1;
            reject(new DOMException('The operation was aborted.', 'AbortError'));
          };
          // Long delay so a non-abort regression would return success=true (no failure count).
          const timer = setTimeout(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
          }, 5_000);
          signal.addEventListener('abort', onAbort, { once: true });
        });
        return jsonResponse({ success: true, status: 'COMPLETE' });
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const controller = new AbortController();
    const pending = runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch(
        'traceless_mfa_complete',
        { transaction_id: 'tx-abort', mfa_pin: '777777' },
        controller.signal,
      ),
    );
    await vi.waitFor(() => expect(fetchStarted).toBe(1));
    controller.abort();
    const res = await pending;
    expect(abortedBranch).toBe(1);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/timed out|unreachable/i);
    expect(mfaOrgBudgetSnapshotForTests(FAKE_ORG_UUID)?.failures).toBe(1);
    expect(mfaLockoutSnapshotForTests(FAKE_ORG_UUID, 'tx-abort')?.failures).toBe(1);
  });

  it('treats HTTP 200 without success===true as an MFA failure', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([always(() => jsonResponse({ status: 'COMPLETE' }))]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-nosuccess', mfa_pin: '888888' }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/success=true/i);
    expect(mfaOrgBudgetSnapshotForTests(FAKE_ORG_UUID)?.failures).toBe(1);
    expect(mfaLockoutSnapshotForTests(FAKE_ORG_UUID, 'tx-nosuccess')?.failures).toBe(1);
  });

  it('admits at most five parallel MFA completions against one transaction', async () => {
    __setSignRequestForTests(() => ({}));
    let vendorCalls = 0;
    mockUpstream([
      always(async () => {
        vendorCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 40));
        return new Response(JSON.stringify({ message: 'Invalid PIN' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' },
        });
      }),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        runWithCredentials(FAKE_CREDS, () =>
          toolset.dispatch('traceless_mfa_complete', { transaction_id: 'tx-parallel', mfa_pin: '444444' }),
        ),
      ),
    );
    expect(vendorCalls).toBe(MFA_MAX_FAILED_ATTEMPTS);
    expect(results.filter((r) => r.isError).length).toBe(10);
    const lockedCount = results.filter((r) => /locked/i.test(textOf(r))).length;
    expect(lockedCount).toBeGreaterThanOrEqual(5);
  });

  it('rejects short Trace passphrases before any vendor call', async () => {
    __setSignRequestForTests(() => ({}));
    const { fetchMock } = mockUpstream();
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_strong',
        recipient_email: 'user@example.com',
        passphrase: 'abc',
      }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/at least 8 characters/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('redacts the generated password on the tool error path', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      (call) => {
        if (call.url.pathname.endsWith(`/password/${FAKE_ORG_UUID}`)) {
          return jsonResponse({ success: true, password: 'LeakMeOnErrorPath99!', password_type: 'traceless_strong' });
        }
        if (call.url.pathname.includes(`/trace/${FAKE_ORG_UUID}`)) {
          return new Response(JSON.stringify({ message: 'Trace failed LeakMeOnErrorPath99!' }), {
            status: 500,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', {
        password_type: 'traceless_strong',
        recipient_email: 'user@example.com',
      }),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('LeakMeOnErrorPath99!');
    expect(textOf(res)).toContain('[REDACTED]');
  });

  it('caps MFA PIN length before accepting the pin', async () => {
    __setSignRequestForTests(() => ({}));
    const toolset = buildToolset(parseToolTiers(undefined));
    const tooLong = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_complete', {
        transaction_id: 'tx1',
        mfa_pin: '1234567',
      }),
    );
    expect(tooLong.isError).toBe(true);
    expect(textOf(tooLong)).toMatch(/at most 6 digits/i);
  });

  it('includes the upstream status in tool error output', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([
      always(() =>
        new Response(JSON.stringify({ message: 'Try later' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    ]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () => toolset.dispatch('traceless_mfa_poll', { transaction_id: 'tx1' }));
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain('Try later');
    expect(textOf(res)).toContain('(HTTP 429)');
  });

  it('requires an email for ticket and hardware-push MFA while allowing phone-only SMS', async () => {
    __setSignRequestForTests(() => ({}));
    const toolset = buildToolset(parseToolTiers(undefined));
    const duoPush = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_send', {
        mfa_type: 'duo_push',
        recipient_phone: '+15551234567',
      }),
    );
    expect(duoPush.isError).toBe(true);
    expect(textOf(duoPush)).toContain('recipient_email is required for this MFA method.');

    const ticket = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_send', {
        mfa_type: 'ticket',
        recipient_phone: '+15551234567',
        source_id: 'source-id',
        platform: 'cw',
      }),
    );
    expect(ticket.isError).toBe(true);
    expect(textOf(ticket)).toContain('recipient_email is required for ticket MFA.');

    const smsMock = mockUpstream([always(() => jsonResponse({ success: true }))]);
    const sms = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_mfa_send', {
        mfa_type: 'sms',
        recipient_phone: '+15551234567',
      }),
    );
    expect(sms.isError).toBeFalsy();
  });

  it('preserves payload and passphrase contents', async () => {
    __setSignRequestForTests(() => ({}));
    const { calls } = mockUpstream([always(() => jsonResponse({ success: true }))]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_trace_start', {
        payload: '  secret payload  ',
        passphrase: '  secret passphrase  ',
        recipient_email: 'user@example.com',
        send_to_user: true,
      }),
    );
    expect(res.isError).toBeFalsy();
    expect(JSON.parse(String(calls[0].body))).toEqual({
      payload: '  secret payload  ',
      recipient_email: 'user@example.com',
      passphrase: '  secret passphrase  ',
      send_to_user: true,
    });
  });
});
