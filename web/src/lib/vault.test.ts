import { describe, expect, it } from 'vitest';
import type { CredentialMetadata } from '../types';
import {
  countStaleCredentials,
  credentialAgeDays,
  filterCredentials,
  isCredentialStale,
} from './vault';

const NOW = Date.parse('2026-12-26T00:00:00.000Z');

const sampleCreds: CredentialMetadata[] = [
  {
    id: 'c1',
    name: 'syd-prod-ed25519',
    provider: 'local',
    kind: 'ssh_private_key',
    username: 'opsadmin',
    fingerprint: 'SHA256:abc123',
    description: 'Sydney core bastion key',
    created_at: '2026-08-01T00:00:00.000Z',
    rotated_at: '2026-09-01T00:00:00.000Z', // 116 days old -> stale at 90d
    bound_targets: ['syd-core-01'],
  },
  {
    id: 'c2',
    name: 'mel-rdp-keyring',
    provider: 'keyring',
    kind: 'rdp_password',
    username: 'tier0-adm',
    external_ref: 'https://kv-acme.vault.azure.net/secrets/mel-rdp',
    created_at: '2026-12-01T00:00:00.000Z',
    rotated_at: '2026-12-20T00:00:00.000Z', // 6 days old -> fresh
    bound_targets: ['mel-dc-01'],
  },
  {
    id: 'c3',
    name: 'akv-db-root',
    provider: 'azure_key_vault',
    kind: 'ssh_password',
    username: 'dbadmin',
    external_ref: 'https://kv-acme.vault.azure.net/secrets/db-root',
    created_at: '2026-05-01T00:00:00.000Z',
    rotated_at: '2026-06-01T00:00:00.000Z', // 208 days old -> stale
    bound_targets: [],
  },
];

describe('vault credential helpers', () => {
  it('calculates whole credential age days and handles invalid dates safely', () => {
    expect(credentialAgeDays('2026-12-20T00:00:00.000Z', NOW)).toBe(6);
    expect(credentialAgeDays('2027-01-10T00:00:00.000Z', NOW)).toBe(0);
    expect(credentialAgeDays('not-a-date', NOW)).toBe(0);
  });

  it('detects stale credentials accurately against threshold', () => {
    expect(isCredentialStale(sampleCreds[0], 90, NOW)).toBe(true);
    expect(isCredentialStale(sampleCreds[1], 90, NOW)).toBe(false);
    expect(countStaleCredentials(sampleCreds, 90, NOW)).toBe(2);
  });

  it('finds a credential by the words shown in the table', () => {
    const find = (query: string) =>
      filterCredentials(sampleCreds, { query, provider: 'all', staleOnly: false, maxAgeDays: 90 }, NOW).map((c) => c.kind);
    expect(find('ssh private key')).toEqual(['ssh_private_key']);
    expect(find('rdp password')).toEqual(['rdp_password']);
  });

  it('filters by query, bound target name, provider, and overdue status', () => {
    expect(
      filterCredentials(sampleCreds, { query: 'mel-dc-01', provider: 'all', staleOnly: false, maxAgeDays: 90 }, NOW).map(
        (c) => c.id,
      ),
    ).toEqual(['c2']);

    expect(
      filterCredentials(sampleCreds, { query: '', provider: 'local', staleOnly: true, maxAgeDays: 90 }, NOW).map(
        (c) => c.id,
      ),
    ).toEqual(['c1']);

    expect(
      filterCredentials(sampleCreds, { query: '', provider: 'all', staleOnly: true, maxAgeDays: 90 }, NOW).map(
        (c) => c.id,
      ),
    ).toEqual(['c1', 'c3']);
  });
});
