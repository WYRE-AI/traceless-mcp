/**
 * Redact secrets and sensitive Traceless payloads from strings before logging
 * or returning unexpected errors. Never log signing secrets or generated passwords.
 */

const SENSITIVE_KEYS = /^(signingSecret|signing_secret|password|payload|passphrase|mfa_pin|api[_-]?key|secret|token|authorization)$/i;

/** Replace known secret substrings and common sensitive JSON fields. */
export function redactText(text: string, secrets: Array<string | undefined | null> = []): string {
  let out = text;
  for (const secret of secrets) {
    if (!secret || secret.length < 4) continue;
    out = out.split(secret).join('[REDACTED]');
  }
  // JSON-ish "key":"value" for known sensitive keys.
  out = out.replace(
    /("?(?:signingSecret|signing_secret|password|payload|passphrase|mfa_pin|authorization)"?\s*:\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,}\]\s]+)/gi,
    '$1"[REDACTED]"',
  );
  return out;
}

/** Deep-clone JSON for tool results, redacting sensitive keys. */
export function redactValue(value: unknown, secrets: Array<string | undefined | null> = []): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactText(value, secrets);
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, secrets));
  const out: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_KEYS.test(key)) {
      out[key] = '[REDACTED]';
      continue;
    }
    out[key] = redactValue(child, secrets);
  }
  return out;
}

export function renderSafe(
  value: unknown,
  maxChars: number,
  secrets: Array<string | undefined | null> = [],
): string {
  const redacted = redactValue(value, secrets);
  const text = typeof redacted === 'string' ? redacted : JSON.stringify(redacted, null, 2);
  if (text.length <= maxChars) return text;
  return `${text.slice(0, maxChars)}\n…[truncated ${text.length - maxChars} chars]`;
}
