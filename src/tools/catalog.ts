import {
  mfaComplete,
  mfaPoll,
  mfaSend,
  passwordGenerate,
  traceStart,
} from '../client.js';
import {
  admitMfaCompleteAttempt,
  recordMfaCompleteFailure,
  recordMfaCompleteSuccess,
  releaseMfaCompleteAttempt,
} from '../mfa-lockout.js';
import { addRedactionSecret } from '../redaction-scope.js';
import { SigningNotConfiguredError } from '../signing.js';
import { ArgumentError, CredentialError, MfaPinRejectedError, TracelessApiError } from '../types.js';
import type { ToolArgs, ToolDef } from './types.js';

/** Failures known to occur before the outbound request is sent — release, do not count. */
function isMfaPreDispatchFailure(err: unknown): boolean {
  if (err instanceof ArgumentError) return true;
  if (err instanceof CredentialError) return true;
  if (err instanceof SigningNotConfiguredError) return true;
  if (err instanceof TracelessApiError && err.preDispatch) return true;
  return false;
}

/** Vendor rejected the Traceless credentials — do not burn the PIN budget. */
function isConfirmedCredentialFailure(err: unknown): boolean {
  return err instanceof TracelessApiError && (err.status === 401 || err.status === 403);
}

/**
 * Count toward MFA lockout unless the failure is pre-dispatch or a confirmed
 * credential rejection. Post-dispatch abort/timeout/4xx/5xx/redirect all count.
 */
function shouldCountMfaFailure(err: unknown): boolean {
  if (isMfaPreDispatchFailure(err)) return false;
  if (isConfirmedCredentialFailure(err)) return false;
  return true;
}

function settleMfaFailure(reservation: ReturnType<typeof admitMfaCompleteAttempt>, err: unknown): never {
  try {
    recordMfaCompleteFailure(reservation);
  } catch (lockErr) {
    if (lockErr instanceof ArgumentError) {
      const status = err instanceof TracelessApiError ? err.status : undefined;
      throw new TracelessApiError(lockErr.message, status);
    }
    throw lockErr;
  }
  throw err;
}

const MFA_TYPES = ['email', 'sms', 'ticket', 'duo_push', 'ms_push', 'okta_push'] as const;
const PASSWORD_TYPES = ['traceless_simple', 'traceless_strong', 'sha256'] as const;
const PSA_PLATFORMS = ['cw', 'sn', 'at', 'halo'] as const;

/** Hard cap on MFA PIN length (exactly six digits; reject anything longer first). */
export const MAX_MFA_PIN_LENGTH = 6;

/** Minimum Trace passphrase length so redaction always covers accepted values. */
export const MIN_PASSPHRASE_LENGTH = 8;

/**
 * Short Trace lifetime for generated-password delivery (15 minutes).
 * Traceless ApiTrace.ttl is optional seconds (default 86400); see
 * https://assets.traceless.io/Traceless%20API%20v1.3.pdf
 */
export const PASSWORD_TRACE_TTL_SECONDS = 900;

/** Documented ApiTrace.ttl default (one day). */
export const TRACE_TTL_DEFAULT_SECONDS = 86400;

function requireString(args: ToolArgs, key: string): string {
  const value = args[key];
  if (typeof value !== 'string' || !value.trim()) throw new ArgumentError(`${key} is required.`);
  return value.trim();
}

function optionalString(args: ToolArgs, key: string): string | undefined {
  const value = args[key];
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value !== 'string') throw new ArgumentError(`${key} must be a string.`);
  return value.trim();
}

function optionalPreserveString(args: ToolArgs, key: string): string | undefined {
  const value = args[key];
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value !== 'string') throw new ArgumentError(`${key} must be a string.`);
  return value;
}

function requireEnum<T extends string>(args: ToolArgs, key: string, allowed: readonly T[]): T {
  const value = requireString(args, key);
  if (!(allowed as readonly string[]).includes(value)) {
    throw new ArgumentError(`${key} must be one of: ${allowed.join(', ')}.`);
  }
  return value as T;
}

function requireStringPreserve(args: ToolArgs, key: string): string {
  const value = args[key];
  if (typeof value !== 'string' || !value.trim()) throw new ArgumentError(`${key} is required.`);
  return value;
}

/** Optional passphrase; rejects short values so error redaction cannot skip them. */
function optionalPassphrase(args: ToolArgs): string | undefined {
  const passphrase = optionalPreserveString(args, 'passphrase');
  if (passphrase === undefined) return undefined;
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new ArgumentError(`passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
  addRedactionSecret(passphrase);
  return passphrase;
}

/**
 * Runtime tiers match Jev (TypeSafe jev-latest, 2026-12-16): all five tools are admin.
 * MCP annotations still reflect HTTP behavior (poll is a non-mutating GET).
 */
export const CATALOG_TOOLS: readonly ToolDef[] = [
  {
    tier: 'admin',
    tool: {
      name: 'traceless_mfa_poll',
      description:
        'Poll an active Traceless MFA challenge by transaction_id. Returns mfa_status (PENDING, COMPLETE, DENIED, TIMEOUT, FAILED).',
      inputSchema: {
        type: 'object',
        properties: {
          transaction_id: {
            type: 'string',
            description: 'Transaction id returned when the MFA challenge was sent.',
          },
        },
        required: ['transaction_id'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    handler: async (args, creds) => mfaPoll(creds.orgUuid, requireString(args, 'transaction_id')),
  },
  {
    tier: 'admin',
    tool: {
      name: 'traceless_mfa_send',
      description:
        'Send a Traceless MFA / identity-verification challenge (email, sms, ticket, duo_push, ms_push, or okta_push).',
      inputSchema: {
        type: 'object',
        properties: {
          mfa_type: {
            type: 'string',
            enum: [...MFA_TYPES],
            description: 'Delivery route for the MFA challenge.',
          },
          recipient_email: {
            type: 'string',
            description: 'Email for the challenge (required for ticket and hardware push).',
          },
          recipient_phone: {
            type: 'string',
            description: 'Phone number for SMS MFA when email is not used.',
          },
          source_id: {
            type: 'string',
            description: 'Ticket id for paper trail (required for ticket MFA).',
          },
          platform: {
            type: 'string',
            enum: [...PSA_PLATFORMS],
            description: 'PSA code for ticket MFA: cw, sn, at, or halo.',
          },
        },
        required: ['mfa_type'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    handler: async (args, creds) => {
      const mfa_type = requireEnum(args, 'mfa_type', MFA_TYPES);
      const body: Record<string, unknown> = { mfa_type };
      const email = optionalString(args, 'recipient_email');
      const phone = optionalString(args, 'recipient_phone');
      if (email) body.recipient_email = email;
      if (phone) body.recipient_phone = phone;
      if (!email && !phone) throw new ArgumentError('recipient_email or recipient_phone is required.');
      const source_id = optionalString(args, 'source_id');
      const platform = optionalString(args, 'platform');
      const requiresEmail = mfa_type !== 'sms';
      if (mfa_type === 'ticket') {
        if (!email) throw new ArgumentError('recipient_email is required for ticket MFA.');
        if (!source_id) throw new ArgumentError('source_id is required for ticket MFA.');
        if (!platform) throw new ArgumentError('platform is required for ticket MFA.');
        if (!(PSA_PLATFORMS as readonly string[]).includes(platform)) {
          throw new ArgumentError(`platform must be one of: ${PSA_PLATFORMS.join(', ')}.`);
        }
        body.source_id = source_id;
        body.platform = platform;
      } else if (requiresEmail && !email) {
        throw new ArgumentError('recipient_email is required for this MFA method.');
      } else {
        if (source_id) body.source_id = source_id;
        if (platform) body.platform = platform;
      }
      return mfaSend(creds.orgUuid, body);
    },
  },
  {
    tier: 'admin',
    tool: {
      name: 'traceless_mfa_complete',
      description:
        'Complete an email/sms/ticket Traceless MFA challenge with the 6-digit pin relayed by the user.',
      inputSchema: {
        type: 'object',
        properties: {
          transaction_id: {
            type: 'string',
            description: 'Transaction id of the active MFA challenge.',
          },
          mfa_pin: {
            type: 'string',
            description: 'Six-digit MFA pin.',
          },
          status: {
            type: 'string',
            description: 'Must be the string "complete".',
            default: 'complete',
          },
        },
        required: ['transaction_id', 'mfa_pin'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    handler: async (args, creds) => {
      const status = optionalString(args, 'status') ?? 'complete';
      if (status !== 'complete') throw new ArgumentError('status must be "complete".');
      const transaction_id = requireString(args, 'transaction_id');
      const mfa_pin = requireString(args, 'mfa_pin');
      if (mfa_pin.length > MAX_MFA_PIN_LENGTH) {
        throw new ArgumentError(`mfa_pin must be at most ${MAX_MFA_PIN_LENGTH} digits.`);
      }
      if (!/^\d{6}$/.test(mfa_pin)) throw new ArgumentError('mfa_pin must be exactly 6 digits.');
      addRedactionSecret(mfa_pin);
      // Reserve a slot before the vendor call so parallel completions cannot exceed the cap.
      const reservation = admitMfaCompleteAttempt(creds.orgUuid, transaction_id);
      try {
        const result = await mfaComplete(creds.orgUuid, transaction_id, { status, mfa_pin });
        // Fail closed: only an explicit success===true clears the counter.
        if (!result || typeof result !== 'object' || (result as { success?: unknown }).success !== true) {
          const message =
            result &&
            typeof result === 'object' &&
            'message' in result &&
            typeof (result as { message: unknown }).message === 'string'
              ? (result as { message: string }).message
              : 'MFA complete did not return success=true.';
          throw new MfaPinRejectedError(message);
        }
        recordMfaCompleteSuccess(reservation);
        return result;
      } catch (err) {
        if (shouldCountMfaFailure(err)) {
          settleMfaFailure(reservation, err);
        }
        // Pre-dispatch (DNS/SSRF/signing/credentials/local caps) or confirmed 401/403.
        releaseMfaCompleteAttempt(reservation);
        throw err;
      }
    },
  },
  {
    tier: 'admin',
    tool: {
      name: 'traceless_trace_start',
      description:
        'Wrap a text payload (secret / password-reset details) in a Traceless Trace and optionally deliver it by email or SMS.',
      inputSchema: {
        type: 'object',
        properties: {
          payload: {
            type: 'string',
            description: 'Secret text to wrap in the Trace.',
          },
          recipient_email: {
            type: 'string',
            description: 'Email to send the Trace to.',
          },
          recipient_phone: {
            type: 'string',
            description: 'Phone number to SMS the Trace to (if no email).',
          },
          passphrase: {
            type: 'string',
            description: `Optional passphrase required to access the Trace (min ${MIN_PASSPHRASE_LENGTH} characters).`,
            minLength: MIN_PASSPHRASE_LENGTH,
          },
          send_to_user: {
            type: 'boolean',
            description: 'Whether to send the Trace to the user (default true).',
          },
          ttl: {
            type: 'integer',
            description:
              'Lifetime in seconds (Traceless ApiTrace.ttl; default 86400). Positive integer; no published maximum.',
            minimum: 1,
            maximum: TRACE_TTL_DEFAULT_SECONDS * 7,
          },
        },
        required: ['payload'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    handler: async (args, creds) => {
      const body: Record<string, unknown> = { payload: requireStringPreserve(args, 'payload') };
      const email = optionalString(args, 'recipient_email');
      const phone = optionalString(args, 'recipient_phone');
      if (email) body.recipient_email = email;
      if (phone) body.recipient_phone = phone;
      const passphrase = optionalPassphrase(args);
      if (passphrase) body.passphrase = passphrase;
      if (args.send_to_user !== undefined) {
        if (typeof args.send_to_user !== 'boolean') throw new ArgumentError('send_to_user must be a boolean.');
        body.send_to_user = args.send_to_user;
      }
      if (args.ttl !== undefined) {
        if (
          typeof args.ttl !== 'number' ||
          !Number.isInteger(args.ttl) ||
          args.ttl < 1 ||
          args.ttl > TRACE_TTL_DEFAULT_SECONDS * 7
        ) {
          throw new ArgumentError(
            `ttl must be an integer between 1 and ${TRACE_TTL_DEFAULT_SECONDS * 7} seconds.`,
          );
        }
        body.ttl = args.ttl;
      }
      return traceStart(creds.orgUuid, body);
    },
  },
  {
    tier: 'admin',
    tool: {
      name: 'traceless_password_generate',
      description:
        'Generate a password via Traceless (traceless_simple, traceless_strong, or sha256) and deliver it through a short-lived Traceless Trace to a required recipient. Optionally accept a caller-supplied passphrase (shared out of band). Returns only delivery status and transaction identifier; never returns the password, passphrase, or Trace URL.',
      inputSchema: {
        type: 'object',
        properties: {
          password_type: {
            type: 'string',
            enum: [...PASSWORD_TYPES],
            description: 'Password generation profile.',
          },
          recipient_email: {
            type: 'string',
            description: 'Email to send the Trace to (required if recipient_phone is omitted).',
          },
          recipient_phone: {
            type: 'string',
            description: 'Phone number to SMS the Trace to (required if recipient_email is omitted).',
          },
          passphrase: {
            type: 'string',
            description: `Optional Trace passphrase the caller will share out of band (min ${MIN_PASSPHRASE_LENGTH} characters). Never returned or logged by this tool.`,
            minLength: MIN_PASSPHRASE_LENGTH,
          },
        },
        required: ['password_type'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    handler: async (args, creds) => {
      const recipient_email = optionalString(args, 'recipient_email');
      const recipient_phone = optionalString(args, 'recipient_phone');
      if (!recipient_email && !recipient_phone) {
        throw new ArgumentError('recipient_email or recipient_phone is required to deliver the generated password.');
      }
      // Validate passphrase before any vendor call so short values never leave the sidecar.
      const passphrase = optionalPassphrase(args);

      const generated = await passwordGenerate(creds.orgUuid, {
        password_type: requireEnum(args, 'password_type', PASSWORD_TYPES),
      });
      if (
        !generated ||
        typeof generated !== 'object' ||
        (generated as { success?: unknown }).success === false
      ) {
        throw new ArgumentError('Traceless password generation did not succeed; refusing to create a Trace.');
      }
      const password =
        'password' in generated && typeof (generated as { password?: unknown }).password === 'string'
          ? (generated as { password: string }).password
          : '';
      if (!password) {
        throw new ArgumentError('Traceless returned an empty password; refusing to create a Trace.');
      }
      addRedactionSecret(password);

      // ApiTrace fields per https://assets.traceless.io/Traceless%20API%20v1.3.pdf — no max_views.
      const traceBody: Record<string, unknown> = {
        payload: password,
        send_to_user: true,
        ttl: PASSWORD_TRACE_TTL_SECONDS,
      };
      if (recipient_email) traceBody.recipient_email = recipient_email;
      if (recipient_phone) traceBody.recipient_phone = recipient_phone;
      if (passphrase) traceBody.passphrase = passphrase;

      const trace = await traceStart(creds.orgUuid, traceBody);
      const traceRecord = trace && typeof trace === 'object' ? (trace as Record<string, unknown>) : {};
      if (traceRecord.success === false) {
        throw new TracelessApiError('Traceless Trace creation did not succeed.');
      }

      const transactionId =
        typeof traceRecord.transaction_id === 'string'
          ? traceRecord.transaction_id
          : typeof traceRecord.trace_id === 'string'
            ? traceRecord.trace_id
            : typeof traceRecord.id === 'string'
              ? traceRecord.id
              : '';

      const deliveryStatus =
        typeof traceRecord.delivery_status === 'string'
          ? traceRecord.delivery_status
          : typeof traceRecord.status === 'string'
            ? traceRecord.status
            : traceRecord.success === true
              ? 'delivered'
              : 'unknown';

      return {
        status: deliveryStatus,
        transaction_id: transactionId,
        ttl_seconds: PASSWORD_TRACE_TTL_SECONDS,
      };
    },
  },
];
