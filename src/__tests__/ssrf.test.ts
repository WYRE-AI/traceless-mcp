import { afterEach, describe, expect, it, vi } from 'vitest';
import { promises as dnsPromises } from 'node:dns';
import { CredentialError } from '../types.js';
import { resetPublicAddressCache, validatePublicApiBase } from '../ssrf.js';

afterEach(() => {
  resetPublicAddressCache();
  vi.restoreAllMocks();
});

describe('SSRF protection', () => {
  it('rejects private, loopback, link-local, IPv6, and IPv4-mapped addresses', async () => {
    await expect(validatePublicApiBase('https://127.0.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://10.0.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://169.254.1.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://fe80::1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://::ffff:127.0.0.1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://fc00::1')).rejects.toBeInstanceOf(CredentialError);
    await expect(validatePublicApiBase('https://ff02::1')).rejects.toBeInstanceOf(CredentialError);
  });

  it('rejects a hostname that resolves to a private IP', async () => {
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '192.168.1.10', family: 4 }] as never);
    await expect(validatePublicApiBase('https://internal.example')).rejects.toBeInstanceOf(CredentialError);
    expect(lookup).toHaveBeenCalledWith('internal.example', expect.objectContaining({ all: true }));
  });

  it('pins the vetted address when DNS changes between check and connect', async () => {
    const lookup = vi
      .spyOn(dnsPromises, 'lookup')
      .mockResolvedValueOnce([{ address: '8.8.8.8', family: 4 }] as never)
      .mockResolvedValue([{ address: '127.0.0.1', family: 4 }] as never);

    await expect(validatePublicApiBase('https://pinning.example')).resolves.toBe('https://pinning.example');
    await expect(validatePublicApiBase('https://pinning.example')).resolves.toBe('https://pinning.example');
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it('allows a public host after DNS resolution', async () => {
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as never);
    await expect(validatePublicApiBase('https://public.example')).resolves.toBe('https://public.example');
    expect(lookup).toHaveBeenCalledWith('public.example', expect.objectContaining({ all: true }));
  });
});
