# traceless-mcp

WYRE-owned REST sidecar MCP for the [Traceless](https://traceless.com) API (customer request: ITernal / WYREAI-1798). Traceless has no vendor-hosted MCP; this container speaks MCP to Conduit and REST to Traceless.

## Tools

| Tool | Upstream | Runtime tier |
| --- | --- | --- |
| `traceless_mfa_poll` | `GET /api/v1/mfa/{org_uuid}/poll/{transaction_id}` | `admin` |
| `traceless_mfa_send` | `POST /api/v1/mfa/{org_uuid}` | `admin` |
| `traceless_mfa_complete` | `POST /api/v1/mfa/{org_uuid}/complete/{transaction_id}` | `admin` |
| `traceless_trace_start` | `POST /api/v1/trace/{org_uuid}` | `admin` |
| `traceless_password_generate` | `POST /api/v1/password/{org_uuid}` | `admin` |

Jev (TypeSafe `jev-latest`, 2026-12-16) classified every tool as `admin` (poll confidence 0.38). Ratings are recorded in [`tool-tiers.json`](./tool-tiers.json); runtime enforcement matches.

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

**Request signing** is isolated in `src/signing.ts` and is a **no-op** for this connector. Traceless API v1.3 documents signature validation only on `POST /api/v1/flag_secrets` (noted as not currently active); the MFA / Trace / password routes this sidecar calls do not require `signRequest`.

## Endpoints

- `POST /mcp` — MCP Streamable HTTP (stateless)
- `GET /health` — liveness only (no credentials)

## Deploy notes

**`maxReplicas` must be `1`** for this sidecar until MFA complete lockout uses a shared store. Failed-PIN lockout (`traceless_mfa_complete`) is process-local in-memory state: extra replicas each get their own counter and an attacker can multiply attempts by the replica count.

HTTP startup **enforces** a declaration: set `TRACELESS_MAX_REPLICAS=1` (Dockerfile default), or set `TRACELESS_MULTI_REPLICA_ACK=1` only when Conduit (or a shared store) enforces an equivalent per-org MFA complete limit. The declaration is waived only for true insecure loopback (`MCP_ALLOW_INSECURE_DEV=1` with no S2S secret and a loopback bind). A real `CONDUIT_S2S_SECRET` or non-loopback bind still requires the replica declaration. This env gate cannot stop Azure from scaling out — **verify `maxReplicas: 1` in the ACA / deploy config** (that config is not in this repository).

The in-memory counters **reset on process replacement** (restart, crash, or Azure revision update). This sidecar has no shared store and cannot add restart-proof persistence without new infra. **Before enrolment**, enforce a restart-proof per-org limit on `traceless_mfa_complete` in **Conduit** (or another shared store), and keep ACA **`maxReplicas: 1`** in the deploy config outside this repository.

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

## Releases

Published versions and container images are produced by semantic-release on pushes to `main` that include a conventional commit (`feat:`, `fix:`, …). Images are published to `ghcr.io/wyre-ai/traceless-mcp`.

## Blockers

1. Production API host unconfirmed (`dev.traceless.io` NXDOMAIN).
2. No container image published yet (this PR is draft scaffold only).

Layout follows `WYRE-AI/gorelo-mcp` / `WYRE-AI/foundu-mcp`.
