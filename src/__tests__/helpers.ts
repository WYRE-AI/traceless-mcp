import { vi } from 'vitest';
import * as ssrf from '../ssrf.js';
import type { CallToolResult } from '../tools/types.js';
import type { TracelessCredentials } from '../types.js';

/**
 * Every fake credential used by the test suite lives here. Never use real secrets.
 */
export const FAKE_ORG_UUID = '11111111-2222-4333-8444-555555555555';
export const FAKE_SIGNING_SECRET = 'traceless-test-signing-secret-not-real-ABCDEF';
export const FAKE_ENV_SECRET = 'traceless-env-secret-must-not-be-used-000000';
export const FAKE_API_BASE = 'https://8.8.8.8';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';

export const FAKE_CREDS: TracelessCredentials = {
  orgUuid: FAKE_ORG_UUID,
  signingSecret: FAKE_SIGNING_SECRET,
  apiBase: FAKE_API_BASE,
};

export const TOOL_COUNT = 5;

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  redirect: RequestRedirect | undefined;
  body: unknown;
  signal: AbortSignal | undefined;
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

/** Stubs ssrf.publicFetch (undici) as the Traceless API. Unmatched requests answer 599. */
export function mockUpstream(routes: Route[] = []) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const call: RecordedCall = {
      method: init?.method ?? 'GET',
      url,
      headers,
      redirect: init?.redirect,
      body: init?.body,
      signal: init?.signal ?? undefined,
    };
    calls.push(call);
    for (const route of routes) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.spyOn(ssrf, 'publicFetch').mockImplementation(fetchMock as typeof ssrf.publicFetch);
  return { calls, fetchMock };
}

export function always(respond: (call: RecordedCall) => Response | Promise<Response>): Route {
  return (call) => respond(call);
}
