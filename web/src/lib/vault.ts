import type { CredentialKind, CredentialMetadata, ProviderType } from '../types';

export const providerLabels: Record<ProviderType, string> = {
  local: 'Sliprail',
  keyring: 'Keyring',
  azure_key_vault: 'Azure Key Vault',
};

export const kindLabels: Record<CredentialKind, string> = {
  ssh_private_key: 'SSH private key',
  ssh_password: 'SSH password',
  rdp_password: 'RDP password',
  cloud_token: 'Cloud token',
  kube_token: 'Kubernetes token',
};

export interface VaultFilterOptions {
  query: string;
  provider: 'all' | ProviderType;
  staleOnly: boolean;
  maxAgeDays: number;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Computes whole days elapsed since a credential was last rotated.
 */
export function credentialAgeDays(rotatedAt: string, nowMs: number = Date.now()): number {
  const ts = Date.parse(rotatedAt);
  if (!Number.isFinite(ts)) return 0;
  return Math.max(0, Math.floor((nowMs - ts) / MS_PER_DAY));
}

/**
 * Returns true when a static vaulted credential has reached or exceeded the organisation's
 * rotation age threshold (SLIPRAIL_CREDENTIAL_MAX_AGE_DAYS).
 */
export function isCredentialStale(
  cred: CredentialMetadata,
  maxAgeDays: number,
  nowMs: number = Date.now(),
): boolean {
  if (maxAgeDays <= 0) return false;
  return credentialAgeDays(cred.rotated_at, nowMs) >= maxAgeDays;
}

/**
 * Counts credentials currently overdue for rotation.
 */
export function countStaleCredentials(
  creds: CredentialMetadata[],
  maxAgeDays: number,
  nowMs: number = Date.now(),
): number {
  return creds.filter((c) => isCredentialStale(c, maxAgeDays, nowMs)).length;
}

/**
 * Filters vaulted credentials by free-text query (name, username, description, bound target,
 * external ref, or fingerprint), provider type, and optional rotation-overdue flag.
 */
export function filterCredentials(
  creds: CredentialMetadata[],
  opts: VaultFilterOptions,
  nowMs: number = Date.now(),
): CredentialMetadata[] {
  const q = opts.query.trim().toLowerCase();
  return creds.filter((c) => {
    if (opts.provider !== 'all' && c.provider !== opts.provider) {
      return false;
    }
    if (opts.staleOnly && !isCredentialStale(c, opts.maxAgeDays, nowMs)) {
      return false;
    }
    if (q !== '') {
      const hay = [
        c.name,
        c.username,
        c.kind,
        c.provider,
        providerLabels[c.provider] ?? '',
        kindLabels[c.kind] ?? '',
        c.description ?? '',
        c.external_ref ?? '',
        c.fingerprint ?? '',
        ...(c.bound_targets ?? []),
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) {
        return false;
      }
    }
    return true;
  });
}
