# traceless-mcp

WYRE-owned REST sidecar MCP for the [Traceless](https://traceless.com) API (customer request: ITernal / WYREAI-1798). Traceless has no vendor-hosted MCP; this container speaks MCP to Conduit and REST to Traceless.

## Tools

| Tool | Upstream | Runtime tier |
| --- | --- | --- |
| `traceless_mfa_poll` | `GET /api/v1/mfa/{org_uuid}/poll/{transaction_id}` | `read` |
| `traceless_mfa_send` | `POST /api/v1/mfa/{org_uuid}` | `write` |
| `traceless_mfa_complete` | `POST /api/v1/mfa/{org_uuid}/complete/{transaction_id}` | `write` |
| `traceless_trace_start` | `POST /api/v1/trace/{org_uuid}` | `write` |
| `traceless_password_generate` | `POST /api/v1/password/{org_uuid}` | `write` |

Jev (TypeSafe) classification is recorded in [`tool-tiers.json`](./tool-tiers.json). Until Jev is reachable, every tool is `pending-jev`. Runtime tiers use `read` / `write` only — unclassified tools are **never** defaulted to `admin`.

## Auth

**Traceless credentials** (from Settings → API Credentials):

- Organization UUID (API Endpoint UUID)
- API Signing Secret
- API base URL (**required**, no default — production host is unconfirmed; `dev.traceless.io` does not resolve)

**Gateway mode** (`AUTH_MODE=gateway`, container default): per-request headers

- `X-Traceless-Org-Uuid`
- `X-Traceless-Signing-Secret`
- `X-Traceless-Api-Base`
- `X-Gateway-S2S` (HMAC over `CONDUIT_S2S_SECRET`; fails closed on empty/placeholder secrets)

**Request signing** is isolated in `src/signing.ts` and is **unimplemented**: public docs do not publish the HMAC algorithm. Upstream calls fail with a clear error until that blocker is resolved. Do not invent a signing scheme.

## Endpoints

- `POST /mcp` — MCP Streamable HTTP (stateless)
- `GET /health` — liveness only (no credentials)

## Development

```bash
npm ci
npm test
npm run build
```

HTTP local (insecure loopback only):

```bash
MCP_ALLOW_INSECURE_DEV=1 MCP_TRANSPORT=http AUTH_MODE=gateway npm run start:http
```

See `.env.example`. Never commit real secrets; never log `CONDUIT_S2S_SECRET` or the Traceless signing secret.

## Blockers

1. Traceless request-signing algorithm not published.
2. Production API host unconfirmed (`dev.traceless.io` NXDOMAIN).
3. Jev classification pending (`tool-tiers.json`).
4. No container image published yet (this PR is draft scaffold only).

Layout follows `WYRE-AI/gorelo-mcp` / `WYRE-AI/foundu-mcp`.
