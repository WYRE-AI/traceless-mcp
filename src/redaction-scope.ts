import { AsyncLocalStorage } from 'node:async_hooks';

const store = new AsyncLocalStorage<{ secrets: string[] }>();

/** Run fn with a request-scoped list of extra redaction secrets. */
export function runWithRedactionScope<T>(fn: () => T): T {
  return store.run({ secrets: [] }, fn);
}

/** Register a secret that must never appear in tool results or error text. */
export function addRedactionSecret(secret: string | undefined | null): void {
  if (!secret || secret.length < 4) return;
  const scope = store.getStore();
  if (!scope) return;
  if (!scope.secrets.includes(secret)) scope.secrets.push(secret);
}

export function scopedRedactionSecrets(): string[] {
  return store.getStore()?.secrets ?? [];
}
