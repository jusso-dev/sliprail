import type { User } from '../types';

export type UserHygieneFilter = 'all' | 'locked' | 'no_mfa' | 'disabled';

export interface UserHygieneSummary {
  total: number;
  enabled: number;
  disabled: number;
  locked: number;
  localWithoutMFA: number;
  activeSessions: number;
}

/** Labels an account as active, disabled by an administrator, or suspended by the access policy. */
export function accountStatus(user: User): 'active' | 'disabled' | 'suspended' {
  if (user.enabled) return 'active';
  return user.disabled_reason === 'inactivity' || user.disabled_reason === 'revalidation_overdue'
    ? 'suspended'
    : 'disabled';
}

export function summariseUserHygiene(users: User[]): UserHygieneSummary {
  let enabled = 0;
  let disabled = 0;
  let locked = 0;
  let localWithoutMFA = 0;
  let activeSessions = 0;

  for (const u of users) {
    if (u.enabled) {
      enabled++;
      if (u.auth_provider === 'local' && !u.totp_enabled) {
        localWithoutMFA++;
      }
    } else {
      disabled++;
    }
    if (u.locked) {
      locked++;
    }
    activeSessions += u.active_auth_sessions ?? 0;
  }

  return {
    total: users.length,
    enabled,
    disabled,
    locked,
    localWithoutMFA,
    activeSessions,
  };
}

export function filterUsers(
  users: User[],
  opts: { query?: string; filter?: UserHygieneFilter } = {}
): User[] {
  const q = (opts.query ?? '').trim().toLowerCase();
  const filter = opts.filter ?? 'all';

  return users.filter((u) => {
    if (filter === 'locked' && !u.locked) return false;
    if (filter === 'disabled' && u.enabled) return false;
    if (filter === 'no_mfa' && !(u.enabled && u.auth_provider === 'local' && !u.totp_enabled)) {
      return false;
    }
    if (!q) return true;
    return (
      u.email.toLowerCase().includes(q) ||
      u.display_name.toLowerCase().includes(q) ||
      u.role.toLowerCase().includes(q) ||
      u.auth_provider.toLowerCase().includes(q)
    );
  });
}
