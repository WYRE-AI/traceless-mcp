import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MAX_BODY_BYTES, resetGatewayLock } from '../config.js';
import {
  HTTP_REQUEST_TIMEOUT_MS,
  resolveHttpConfig,
  s2sSecretProblem,
  startHttpServer,
  StartupError,
  type HttpConfig,
} from '../http.js';
import { __setSignRequestForTests } from '../signing.js';
import { resetToolsets } from '../tools/index.js';
import {
  FAKE_API_BASE,
  FAKE_ORG_UUID,
  FAKE_S2S_SECRET,
  FAKE_SIGNING_SECRET,
  TOOL_COUNT,
} from './helpers.js';

const ENV_KEYS = [
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_HOST',
  'MCP_HTTP_PORT',
  'MCP_ALLOWED_HOSTS',
  'TRACELESS_ORG_UUID',
  'TRACELESS_SIGNING_SECRET',
  'TRACELESS_API_BASE',
  'TRACELESS_TOOL_TIERS',
  'TRACELESS_MAX_REPLICAS',
  'TRACELESS_MULTI_REPLICA_ACK',
];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});
afterEach(async () => {
  __setSignRequestForTests(null);
  vi.unstubAllGlobals();
  resetGatewayLock();
  resetToolsets();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = {
    s2sSecret: FAKE_S2S_SECRET,
    host: '127.0.0.1',
    port: 0,
    authMode: 'gateway',
    allowedHosts: null,
    ...overrides,
  };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

const listTools = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });

const gatewayHeaders = {
  'x-traceless-org-uuid': FAKE_ORG_UUID,
  'x-traceless-signing-secret': FAKE_SIGNING_SECRET,
  'x-traceless-api-base': FAKE_API_BASE,
};

function post(port: number, body: string, headers: Record<string, string> = {}, path = '/mcp') {
  return fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body,
  });
}

type RpcResult = { result?: { tools?: Array<{ name: string }> }; error?: { message: string } };

describe('resolveHttpConfig (startup fails closed)', () => {
  it('refuses an empty S2S secret', () => {
    expect(() =>
      resolveHttpConfig({ MCP_TRANSPORT: 'http', MCP_HTTP_PORT: '8080', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway' }),
    ).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['unknown', /shorter than 32/],
    ['a'.repeat(64), /repeated/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });

  it('accepts a strong secret in gateway mode without env Traceless credentials', () => {
    const cfg = resolveHttpConfig({
      CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
      AUTH_MODE: 'gateway',
      MCP_HTTP_PORT: '8080',
      TRACELESS_MAX_REPLICAS: '1',
    });
    expect(cfg.authMode).toBe('gateway');
    expect(cfg.s2sSecret).toBe(FAKE_S2S_SECRET);
  });

  it('refuses to start without TRACELESS_MAX_REPLICAS=1 or multi-replica ACK', () => {
    expect(() =>
      resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway', MCP_HTTP_PORT: '8080' }),
    ).toThrow(/TRACELESS_MAX_REPLICAS=1/);
  });

  it('allows multi-replica only with an explicit ACK', () => {
    const cfg = resolveHttpConfig({
      CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
      AUTH_MODE: 'gateway',
      MCP_HTTP_PORT: '8080',
      TRACELESS_MULTI_REPLICA_ACK: '1',
    });
    expect(cfg.authMode).toBe('gateway');
  });

  it('skips the replica check for insecure local development', () => {
    const cfg = resolveHttpConfig({
      AUTH_MODE: 'gateway',
      MCP_ALLOW_INSECURE_DEV: '1',
      MCP_HTTP_PORT: '8080',
    });
    expect(cfg.host).toBe('127.0.0.1');
  });

  it('does not waive replica declaration when MCP_ALLOW_INSECURE_DEV is set with a real S2S secret', () => {
    expect(() =>
      resolveHttpConfig({
        CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
        AUTH_MODE: 'gateway',
        MCP_ALLOW_INSECURE_DEV: '1',
        MCP_HTTP_PORT: '8080',
        MCP_HTTP_HOST: '0.0.0.0',
      }),
    ).toThrow(/TRACELESS_MAX_REPLICAS=1/);
  });

  it('requires replica declaration with a real S2S secret even on loopback when the insecure flag is set', () => {
    expect(() =>
      resolveHttpConfig({
        CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
        AUTH_MODE: 'gateway',
        MCP_ALLOW_INSECURE_DEV: '1',
        MCP_HTTP_PORT: '8080',
        MCP_HTTP_HOST: '127.0.0.1',
      }),
    ).toThrow(/TRACELESS_MAX_REPLICAS=1/);
  });

  it('allows insecure flag with a real S2S secret when TRACELESS_MAX_REPLICAS=1', () => {
    const cfg = resolveHttpConfig({
      CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
      AUTH_MODE: 'gateway',
      MCP_ALLOW_INSECURE_DEV: '1',
      MCP_HTTP_PORT: '8080',
      MCP_HTTP_HOST: '0.0.0.0',
      TRACELESS_MAX_REPLICAS: '1',
    });
    expect(cfg.host).toBe('0.0.0.0');
    expect(cfg.s2sSecret).toBe(FAKE_S2S_SECRET);
  });
});

describe('HTTP /health and /mcp', () => {
  it('sets an explicit requestTimeout of about 30s', async () => {
    await listen();
    const server = servers[servers.length - 1];
    expect(server).toBeDefined();
    expect(server!.requestTimeout).toBe(HTTP_REQUEST_TIMEOUT_MS);
    expect(HTTP_REQUEST_TIMEOUT_MS).toBe(30_000);
  });

  it('serves unauthenticated /health', async () => {
    const port = await listen();
    const res = await fetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; mode: string };
    expect(body.status).toBe('ok');
    expect(body.mode).toBe('gateway');
  });

  it('rejects /mcp without X-Gateway-S2S', async () => {
    const port = await listen();
    const res = await post(port, listTools, gatewayHeaders);
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-Gateway-S2S/);
  });

  it('rejects /mcp with placeholder-forged S2S but missing gateway credentials', async () => {
    const port = await listen();
    const res = await post(port, listTools, { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-Traceless-/);
  });

  it('rejects /mcp when API base header is missing (required, no default)', async () => {
    const port = await listen();
    const res = await post(port, listTools, {
      'x-gateway-s2s': mint(FAKE_S2S_SECRET),
      'x-traceless-org-uuid': FAKE_ORG_UUID,
      'x-traceless-signing-secret': FAKE_SIGNING_SECRET,
    });
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-Traceless-Api-Base/);
  });

  it('rejects non-RFC-4122 X-Traceless-Org-Uuid with HTTP 400', async () => {
    const port = await listen();
    const res = await post(port, listTools, {
      'x-gateway-s2s': mint(FAKE_S2S_SECRET),
      ...gatewayHeaders,
      'x-traceless-org-uuid': 'not-a-real-uuid-token',
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toMatch(/RFC 4122/i);
  });

  it('lists tools when S2S + gateway credentials are valid', async () => {
    const port = await listen();
    const res = await post(port, listTools, {
      'x-gateway-s2s': mint(FAKE_S2S_SECRET),
      ...gatewayHeaders,
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as RpcResult;
    expect(body.result?.tools).toHaveLength(TOOL_COUNT);
    expect(body.result?.tools?.map((t) => t.name)).toContain('traceless_mfa_poll');
  });

  it('narrows tools via X-Conduit-Tool-Tiers (admin-only catalog)', async () => {
    const port = await listen();
    const empty = await post(port, listTools, {
      'x-gateway-s2s': mint(FAKE_S2S_SECRET),
      ...gatewayHeaders,
      'x-conduit-tool-tiers': 'read',
    });
    expect(((await empty.json()) as RpcResult).result?.tools).toEqual([]);

    const admin = await post(port, listTools, {
      'x-gateway-s2s': mint(FAKE_S2S_SECRET),
      ...gatewayHeaders,
      'x-conduit-tool-tiers': 'admin',
    });
    const body = (await admin.json()) as RpcResult;
    expect(body.result?.tools).toHaveLength(TOOL_COUNT);
  });

  it('returns 413 for a chunked body larger than MAX_BODY_BYTES', async () => {
    const port = await listen();
    const chunk = Buffer.alloc(64 * 1024, 0x61);
    const oversized = Readable.from(
      (async function* () {
        let sent = 0;
        while (sent <= MAX_BODY_BYTES) {
          yield chunk;
          sent += chunk.length;
        }
      })(),
    );
    const res = await fetch(
      `http://127.0.0.1:${port}/mcp`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-gateway-s2s': mint(FAKE_S2S_SECRET),
          ...gatewayHeaders,
        },
        // Stream body without Content-Length → Transfer-Encoding: chunked.
        body: oversized,
        // Node fetch requires duplex when body is a stream.
        duplex: 'half',
      } as unknown as RequestInit,
    );
    expect(res.status).toBe(413);
    expect(res.headers.get('connection')?.toLowerCase()).toBe('close');
    const body = (await res.json()) as { error?: string };
    expect(body.error).toMatch(/exceeds/i);
  });
});
