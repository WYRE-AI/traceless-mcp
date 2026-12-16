import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runWithCredentials } from '../client.js';
import { ALL_TIERS, DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import { __setSignRequestForTests } from '../signing.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs, resetToolsets } from '../tools/index.js';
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
  vi.unstubAllGlobals();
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

  it('redacts password fields from tool results', async () => {
    __setSignRequestForTests(() => ({}));
    mockUpstream([always(() => jsonResponse({ success: true, password: 'SuperSecretPass1!', password_type: 'traceless_strong' }))]);
    const toolset = buildToolset(parseToolTiers(undefined));
    const res = await runWithCredentials(FAKE_CREDS, () =>
      toolset.dispatch('traceless_password_generate', { password_type: 'traceless_strong' }),
    );
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toContain('[REDACTED]');
    expect(textOf(res)).not.toContain('SuperSecretPass1!');
  });
});
