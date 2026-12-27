import { describe, expect, it } from 'vitest';
import type { User } from '../types';
import { accountStatus, filterUsers, summariseUserHygiene } from './users';

function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: 'u-1',
    email: 'alice@acme.demo',
    display_name: 'Alice Operator',
    role: 'operator',
    auth_provider: 'local',
    enabled: true,
    totp_enabled: false,
    locked: false,
    active_auth_sessions: 1,
    created_at: '2026-12-25T00:00:00Z',
    updated_at: '2026-12-25T00:00:00Z',
    ...overrides,
  };
}

describe('users hygiene helpers', () => {
  const roster: User[] = [
    makeUser({ id: '1', email: 'alice@acme.demo', auth_provider: 'local', enabled: true, totp_enabled: false, locked: true, active_auth_sessions: 0 }),
    makeUser({ id: '2', email: 'bob@acme.demo', auth_provider: 'local', enabled: true, totp_enabled: true, active_auth_sessions: 2 }),
    makeUser({ id: '3', email: 'carol@acme.demo', auth_provider: 'oidc', role: 'admin', enabled: true, totp_enabled: false, active_auth_sessions: 1 }),
    makeUser({ id: '4', email: 'ex.staff@acme.demo', auth_provider: 'local', enabled: false, totp_enabled: false, active_auth_sessions: 0 }),
  ];

  it('computes accurate Essential Eight account hygiene summary counts', () => {
    expect(summariseUserHygiene(roster)).toEqual({
      total: 4,
      enabled: 3,
      disabled: 1,
      locked: 1,
      localWithoutMFA: 1,
      activeSessions: 3,
    });
  });

  it('separates suspended accounts from ones an administrator disabled', () => {
    expect(accountStatus(makeUser())).toBe('active');
    expect(accountStatus(makeUser({ enabled: false }))).toBe('disabled');
    expect(accountStatus(makeUser({ enabled: false, disabled_reason: 'administrator' }))).toBe('disabled');
    expect(accountStatus(makeUser({ enabled: false, disabled_reason: 'inactivity' }))).toBe('suspended');
  });

  it('filters users by locked, no_mfa (active local only), disabled, and search query', () => {
    expect(filterUsers(roster, { filter: 'locked' }).map((u) => u.id)).toEqual(['1']);
    expect(filterUsers(roster, { filter: 'no_mfa' }).map((u) => u.id)).toEqual(['1']);
    expect(filterUsers(roster, { filter: 'disabled' }).map((u) => u.id)).toEqual(['4']);
    expect(filterUsers(roster, { query: 'oidc' }).map((u) => u.id)).toEqual(['3']);
    expect(filterUsers(roster, { query: 'bob' }).map((u) => u.id)).toEqual(['2']);
  });
});
