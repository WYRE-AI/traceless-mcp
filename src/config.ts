/**
 * Tool tiers mirror the Conduit fleet contract (read / write / admin).
 * Jev (TypeSafe jev-latest, 2026-12-16) rated every Traceless tool admin;
 * see tool-tiers.json. Runtime enforcement matches those ratings.
 */
export type ToolTier = 'read' | 'write' | 'admin';

export const ALL_TIERS: readonly ToolTier[] = ['read', 'write', 'admin'];

/** Default enabled tiers: admin (all current tools are admin per Jev). */
export const DEFAULT_TIERS: readonly ToolTier[] = ['admin'];

/** Env var naming the enabled tool tiers. */
export const TOOL_TIERS_ENV = 'TRACELESS_TOOL_TIERS';

/** Env credentials for stdio / AUTH_MODE=env. Never read in gateway mode. */
export const ORG_UUID_ENV = 'TRACELESS_ORG_UUID';
export const SIGNING_SECRET_ENV = 'TRACELESS_SIGNING_SECRET';
/** Required HTTPS origin. No default — production host is unconfirmed. */
export const API_BASE_ENV = 'TRACELESS_API_BASE';

/**
 * Parses TRACELESS_TOOL_TIERS. Unset or blank means DEFAULT_TIERS. An unknown
 * value throws so a typo fails loudly at startup.
 */
export function parseToolTiers(raw: string | undefined): ReadonlySet<ToolTier> {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return new Set(DEFAULT_TIERS);
  const tiers = new Set<ToolTier>();
  for (const part of trimmed.split(',')) {
    const value = part.trim().toLowerCase();
    if (!value) continue;
    if (!(ALL_TIERS as readonly string[]).includes(value)) {
      throw new Error(`Invalid ${TOOL_TIERS_ENV} entry "${value}". Allowed: ${ALL_TIERS.join(', ')}.`);
    }
    tiers.add(value as ToolTier);
  }
  if (tiers.size === 0) return new Set(DEFAULT_TIERS);
  return tiers;
}

function positiveInt(raw: string | undefined, fallback: number, max: number, min = 1): number {
  const n = Number.parseInt((raw ?? '').trim(), 10);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(n, max);
}

export const MAX_BODY_BYTES = 1024 * 1024;

export function requestTimeoutMs(): number {
  return positiveInt(process.env.TRACELESS_REQUEST_TIMEOUT_MS, 30_000, 120_000);
}

export function maxResponseChars(): number {
  return positiveInt(process.env.TRACELESS_MAX_RESPONSE_CHARS, 60_000, 1_000_000);
}

export function maxUpstreamBytes(): number {
  return positiveInt(process.env.TRACELESS_MAX_UPSTREAM_BYTES, 4 * 1024 * 1024, 128 * 1024 * 1024);
}

export type AuthMode = 'gateway' | 'env';

/**
 * The single AUTH_MODE parser (trimmed, case-insensitive). Unset or blank is
 * `env`; anything else unknown throws.
 */
export function parseAuthMode(raw: string | undefined): AuthMode {
  const value = (raw ?? '').trim().toLowerCase() || 'env';
  if (value !== 'gateway' && value !== 'env') {
    throw new Error(`AUTH_MODE must be "gateway" or "env" (got "${(raw ?? '').trim()}").`);
  }
  return value;
}

let gatewayLocked = false;

/** Called once the HTTP server starts in gateway mode. Irreversible for the process lifetime. */
export function lockGatewayMode(): void {
  gatewayLocked = true;
}

/** Test-only. */
export function resetGatewayLock(): void {
  gatewayLocked = false;
}

/** Fails closed: an unparseable AUTH_MODE counts as gateway, so env credentials are never used by mistake. */
export function isGatewayMode(): boolean {
  if (gatewayLocked) return true;
  try {
    return parseAuthMode(process.env.AUTH_MODE) === 'gateway';
  } catch {
    return true;
  }
}

/**
 * MFA lockout is process-local. HTTP startup requires an explicit single-replica
 * declaration (TRACELESS_MAX_REPLICAS=1) matching ACA maxReplicas=1, or an
 * acknowledgement that Conduit (or a shared store) enforces an equivalent limit.
 */
export const MAX_REPLICAS_ENV = 'TRACELESS_MAX_REPLICAS';
export const MULTI_REPLICA_ACK_ENV = 'TRACELESS_MULTI_REPLICA_ACK';

/**
 * Fails closed unless the operator declares maxReplicas=1 or acknowledges a
 * multi-replica deployment with an external MFA complete rate limit.
 *
 * `MCP_ALLOW_INSECURE_DEV=1` waives the declaration only for true loopback
 * insecure mode (no real S2S secret and a loopback bind). Callers must pass
 * `insecureLoopback: true` only after resolving that path; a real S2S secret
 * or non-loopback bind never waives.
 */
export function assertMfaLockoutReplicaConfig(
  env: NodeJS.ProcessEnv = process.env,
  options?: { insecureLoopback?: boolean },
): void {
  if (options?.insecureLoopback === true && (env.MCP_ALLOW_INSECURE_DEV ?? '').trim() === '1') {
    return;
  }
  if ((env[MULTI_REPLICA_ACK_ENV] ?? '').trim() === '1') return;
  const raw = (env[MAX_REPLICAS_ENV] ?? '').trim();
  if (raw === '1') return;
  throw new Error(
    `Refusing to start: MFA complete lockout is process-local in-memory state. Set ${MAX_REPLICAS_ENV}=1 (Azure Container Apps maxReplicas=1), or set ${MULTI_REPLICA_ACK_ENV}=1 only when Conduit (or a shared store) enforces an equivalent per-org MFA complete limit that survives replica count and process replacement.`,
  );
}

/** Header Conduit may send to narrow (never widen) the enabled tiers for one request. */
export const TOOL_TIERS_HEADER = 'x-conduit-tool-tiers';

/**
 * Intersects the configured tiers with a per-request tier header. Unknown or
 * not-configured entries are dropped, so the header can only remove tiers.
 * A present header that names no configured tier (including an empty one)
 * yields an empty set (no tools), not the configured default.
 */
export function narrowTiers(configured: ReadonlySet<ToolTier>, header: string | undefined): ReadonlySet<ToolTier> {
  if (header === undefined) return configured;
  const requested = new Set(
    header
      .split(',')
      .map((p) => p.trim().toLowerCase())
      .filter(Boolean),
  );
  return new Set(ALL_TIERS.filter((t) => configured.has(t) && requested.has(t)));
}
