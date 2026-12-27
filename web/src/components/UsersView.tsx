import { useEffect, useRef, useState } from 'react';
import { Check, Copy, MoreHorizontal, Plus } from 'lucide-react';
import { Dialog } from './Dialog';
import { DialogTitle } from './DialogTitle';
import { Menu } from './Menu';
import { Notice, SearchField } from './Notice';
import { PageHeader } from './PageHeader';
import { Tabs } from './Tabs';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { createLatestRequestTracker } from '../lib/asyncGuard';
import { formatDateTime } from '../lib/time';
import { useModalDialog } from '../lib/modalA11y';
import { accountStatus, filterUsers, summariseUserHygiene, type UserHygieneFilter } from '../lib/users';
import type { APIToken, APITokenScope, Role, User } from '../types';
import { AccessReviewPanel } from './AccessReviewPanel';
import { useActionDialog } from './ActionDialog';
import { RoleBadge, StatusBadge } from './Badges';

const AVAILABLE_SCOPES: { id: APITokenScope; label: string; hint: string }[] = [
  { id: 'audit:read', label: 'audit:read', hint: 'The audit log' },
  { id: 'compliance:read', label: 'compliance:read', hint: 'The compliance report' },
  { id: 'inventory:read', label: 'inventory:read', hint: 'Targets and credentials, without the secrets' },
  { id: 'sessions:read', label: 'sessions:read', hint: 'Sessions, commands, and recordings' },
];

interface UsersViewProps {
  currentUser: User;
  /** People can sign in with a password of Sliprail, so an administrator can add them. */
  localAccounts: boolean;
  /** The name of the identity provider, if Sliprail knows it. */
  provider?: string;
}

export function UsersView({ currentUser, localAccounts, provider }: UsersViewProps) {
  const dialog = useActionDialog();
  const [users, setUsers] = useState<User[]>([]);
  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [view, setView] = useUrlState<'people' | 'review' | 'tokens'>('view', 'people', ['people', 'review', 'tokens']);
  const [userSearch, setUserSearch] = useUrlState<string>('q', '');
  const [hygieneFilter, setHygieneFilter] = useUrlState<UserHygieneFilter>('accounts', 'all', ['all', 'locked', 'no_mfa', 'disabled']);

  const [showCreate, setShowCreate] = useState(false);
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [role, setRole] = useState<Role>('operator');
  const [password, setPassword] = useState('');
  const [resetUser, setResetUser] = useState<User | null>(null);
  const [groupsOf, setGroupsOf] = useState<User | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetBusy, setResetBusy] = useState(false);

  const [showCreateToken, setShowCreateToken] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenScopes, setTokenScopes] = useState<APITokenScope[]>(['audit:read', 'compliance:read']);
  const [tokenDays, setTokenDays] = useState(90);
  const [revealedToken, setRevealedToken] = useState<{ name: string; bearer: string } | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const loadReqRef = useRef(createLatestRequestTracker());
  const modalRef = useModalDialog(showCreateToken || showCreate || Boolean(resetUser), () => {
    setShowCreateToken(false);
    setShowCreate(false);
    setResetUser(null);
  });

  const load = async () => {
    const reqToken = loadReqRef.current.next();
    setLoading(true);
    try {
      const [usersRes, tokensRes] = await Promise.all([api.listUsers(), api.listAPITokens()]);
      if (!loadReqRef.current.isLatest(reqToken)) return;
      setUsers(usersRes.users);
      setTokens(tokensRes.tokens);
    } catch (err) {
      if (!loadReqRef.current.isLatest(reqToken)) return;
      setError(err instanceof Error ? err.message : 'The users could not be loaded. Try again.');
    } finally {
      if (loadReqRef.current.isLatest(reqToken)) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    const tracker = loadReqRef.current;
    void load();
    return () => tracker.invalidate();
  }, []);

  useEffect(() => {
    if (!showCreate && !showCreateToken && !resetUser) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowCreate(false);
        setShowCreateToken(false);
        setResetUser(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showCreate, showCreateToken, resetUser]);

  const isAdmin = currentUser.role === 'admin';
  const hygiene = summariseUserHygiene(users);
  const filteredUsers = filterUsers(users, { query: userSearch, filter: hygieneFilter });

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await api.createUser({ email, display_name: displayName, role, password });
      setShowCreate(false);
      setEmail('');
      setDisplayName('');
      setPassword('');
      setNotice('User added.');
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The user could not be added. Try again.');
    }
  };

  const handleRoleChange = async (u: User, nextRole: Role) => {
    setError('');
    setNotice('');
    try {
      await api.updateUser(u.id, { role: nextRole });
      setNotice(`${u.email} is now ${{ admin: 'an administrator', approver: 'an approver', auditor: 'an auditor', operator: 'an operator' }[nextRole]}.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The role could not be changed. Try again.');
    }
  };

  const handleToggleEnabled = async (u: User) => {
    setError('');
    setNotice('');
    if (u.enabled) {
      const confirmed = await dialog.confirm({
        title: `Turn off the account of ${u.email}?`,
        description: 'They are signed out now. Their requests are cancelled, their access ends, and any open session is cut off.',
        confirmLabel: 'Turn off account',
        tone: 'danger',
      });
      if (!confirmed) return;
    }
    try {
      await api.updateUser(u.id, { enabled: !u.enabled });
      setNotice(u.enabled ? `The account of ${u.email} is off, and all access has ended.` : `The account of ${u.email} is on again.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The account could not be changed. Try again.');
    }
  };

  const handleOffboardSuspended = async (u: User) => {
    setError('');
    setNotice('');
    const confirmed = await dialog.confirm({
      title: `Turn off the account of ${u.email}?`,
      description: 'It is suspended now, so an access review could bring it back. After this, only an administrator can.',
      confirmLabel: 'Turn off account',
      tone: 'danger',
    });
    if (!confirmed) return;
    try {
      await api.updateUser(u.id, { enabled: false });
      setNotice(`The account of ${u.email} is off.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The account could not be turned off. Try again.');
    }
  };

  const handleRevokeSessions = async (u: User) => {
    setError('');
    setNotice('');
    try {
      await api.revokeUserSessions(u.id);
      setNotice(`${u.email} is signed out everywhere.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The user could not be signed out. Try again.');
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetUser) return;
    setResetBusy(true);
    setError('');
    setNotice('');
    try {
      await api.resetUserPassword(resetUser.id, resetPassword);
      setNotice(`${resetUser.email} has a new password, and is signed out everywhere.`);
      setResetUser(null);
      setResetPassword('');
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The password could not be changed. Try again.');
    } finally {
      setResetBusy(false);
    }
  };

  const handleUnlockUser = async (u: User) => {
    setError('');
    setNotice('');
    try {
      await api.unlockUser(u.id);
      setNotice(`${u.email} can sign in again.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The account could not be unlocked. Try again.');
    }
  };

  const toggleTokenScope = (scope: APITokenScope) => {
    setTokenScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]));
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    if (tokenScopes.length === 0) {
      setError('Choose what the token may read.');
      return;
    }
    try {
      const res = await api.createAPIToken({
        name: tokenName,
        scopes: tokenScopes,
        expires_in_days: tokenDays,
      });
      setShowCreateToken(false);
      setTokenName('');
      setTokenScopes(['audit:read', 'compliance:read']);
      setTokenDays(90);
      setCopiedToken(false);
      setRevealedToken({ name: res.token.name, bearer: res.bearer_token });
      setNotice('');
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The token could not be created. Try again.');
    }
  };

  const handleRevokeToken = async (tok: APIToken) => {
    const confirmed = await dialog.confirm({
      title: `Revoke ${tok.name}?`,
      description: 'The tool that uses this token stops working at once.',
      confirmLabel: 'Revoke token',
      tone: 'danger',
    });
    if (!confirmed) return;
    setError('');
    setNotice('');
    try {
      await api.revokeAPIToken(tok.id);
      setNotice(`${tok.name} no longer works.`);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The token could not be revoked. Try again.');
    }
  };

  const copyRevealedToken = async () => {
    if (!revealedToken) return;
    try {
      await navigator.clipboard.writeText(revealedToken.bearer);
      setCopiedToken(true);
    } catch {
      setError('The browser did not allow copying. Select the token and copy it yourself.');
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Users"
        description={!localAccounts && 'People get an account here when they first sign in at your identity provider. Their groups there decide their role.'}
      >
        {view === 'people' && isAdmin && localAccounts && (
          <button
            type="button"
            onClick={() => {
              setError('');
              setShowCreate(true);
            }}
            className="btn btn-primary"
          >
            <Plus />
            Add user
          </button>
        )}
        {view === 'tokens' && (
          <button
            type="button"
            onClick={() => {
              setError('');
              setShowCreateToken(true);
            }}
            className="btn btn-primary"
          >
            <Plus />
            Create token
          </button>
        )}
      </PageHeader>
      <Tabs
        label="Parts of this page"
        tabs={[
          { id: 'people', label: 'People' },
          { id: 'review', label: 'Access review' },
          { id: 'tokens', label: 'API tokens' },
        ]}
        value={view}
        onChange={setView}
      />

      {error && (
        <Notice tone="bad" onDismiss={() => setError('')}>
          {error}
        </Notice>
      )}
      {notice && (
        <Notice tone="good" onDismiss={() => setNotice('')}>
          {notice}
        </Notice>
      )}

      {view === 'people' && <>
      <div className="flex flex-wrap items-center gap-2">
        <SearchField label="Search users" value={userSearch} onChange={setUserSearch} placeholder="Name, email, or role" />
        <select aria-label="Which accounts" value={hygieneFilter} onChange={(e) => setHygieneFilter(e.target.value as UserHygieneFilter)} className="field">
          <option value="all">All accounts</option>
          <option value="no_mfa">Without MFA ({hygiene.localWithoutMFA})</option>
          <option value="locked">Locked ({hygiene.locked})</option>
          <option value="disabled">Turned off ({hygiene.disabled})</option>
        </select>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
        <table className="stack-table w-full text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
            <tr>
              <th className="text-left px-5 py-3">User</th>
              <th className="text-left px-5 py-3">Signs in with</th>
              <th className="text-left px-5 py-3">Role</th>
              <th className="text-left px-5 py-3">Status</th>
              <th className="text-left px-5 py-3">Last sign-in</th>
              {isAdmin && <th className="relative text-right px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              <tr>
                <td colSpan={isAdmin ? 6 : 5} className="px-5 py-8 text-center text-slate-500">
                  Loading users...
                </td>
              </tr>
            ) : filteredUsers.length === 0 ? (
              <tr>
                <td colSpan={isAdmin ? 6 : 5} className="px-5 py-8 text-center text-slate-500">
                  {users.length === 0 ? 'The users could not be loaded.' : 'Nobody matches.'}
                </td>
              </tr>
            ) : (
              filteredUsers.map((u) => {
                const isSelf = u.id === currentUser.id;
                return (
                  <tr key={u.id}>
                    <td className="px-5 py-3">
                      <div className="font-semibold text-slate-900">{u.display_name}</div>
                      <div className="text-xs text-slate-500">{u.email}</div>
                    </td>
                    <td className="px-5 py-3 text-sm text-slate-700">{u.auth_provider === 'local' ? 'Password' : provider || 'Identity provider'}</td>
                    <td className="px-5 py-3">
                      {isAdmin && !isSelf && u.auth_provider === 'local' ? (
                        <select
                          aria-label={`Role for ${u.email}`}
                          value={u.role}
                          onChange={(e) => void handleRoleChange(u, e.target.value as Role)}
                          className="field h-8 text-xs"
                        >
                          <option value="operator">Operator</option>
                          <option value="approver">Approver</option>
                          <option value="auditor">Auditor</option>
                          <option value="admin">Administrator</option>
                        </select>
                      ) : (
                        <span title={u.auth_provider === 'local' ? undefined : 'Set by the group at your identity provider'}>
                          <RoleBadge role={u.role} />
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusBadge status={accountStatus(u)} />
                        {u.auth_provider === 'local' && !u.totp_enabled && u.enabled && (
                          <span className="rounded-md border border-amber-200 bg-amber-50 px-1.5 text-2xs font-medium leading-5 text-amber-800">No MFA</span>
                        )}
                        {u.locked && (
                          <span
                            title={u.locked_until ? `Locked until ${formatDateTime(u.locked_until)}` : 'Account temporarily locked'}
                            className="rounded-md border border-rose-200 bg-rose-50 px-1.5 text-2xs font-medium leading-5 text-rose-800"
                          >
                            Locked
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-600">{u.last_login_at ? formatDateTime(u.last_login_at) : 'Never'}</td>
                    {isAdmin && (
                      <td className="px-5 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {u.locked && (
                            <button
                              type="button"
                              onClick={() => void handleUnlockUser(u)}
                              className="btn btn-sm"
                              title="Clear failed sign-in lockout immediately"
                            >
                              Unlock
                            </button>
                          )}
                          {!isSelf && accountStatus(u) === 'suspended' && (
                            <button
                              type="button"
                              onClick={() => void handleOffboardSuspended(u)}
                              className="btn btn-warn btn-sm"
                              title="An access review can then not bring it back"
                            >
                              Turn off
                            </button>
                          )}
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() => void handleToggleEnabled(u)}
                              className={u.enabled ? 'btn btn-warn btn-sm' : 'btn btn-sm'}
                            >
                                                            {u.enabled ? 'Turn off' : 'Turn on'}
                            </button>
                          )}
                          <Menu
                            iconOnly
                            label={`More for ${u.display_name}`}
                            icon={<MoreHorizontal className="h-4 w-4" />}
                            entries={[
                              ...(u.auth_provider === 'local'
                                ? [
                                    {
                                      label: 'Reset password',
                                      note: 'Also signs them out',
                                      onSelect: () => {
                                        setError('');
                                        setResetPassword('');
                                        setResetUser(u);
                                      },
                                    },
                                  ]
                                : [
                                    {
                                      label: 'Groups',
                                      note: u.groups?.length === 1 ? '1 at the last sign-in' : `${u.groups?.length ?? 0} at the last sign-in`,
                                      onSelect: () => setGroupsOf(u),
                                    },
                                  ]),
                              { label: 'Sign out', note: u.active_auth_sessions === 1 ? 'Signed in on 1 device' : `Signed in on ${u.active_auth_sessions ?? 0} devices`, onSelect: () => void handleRevokeSessions(u) },
                            ]}
                          />
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      </>}

      {view === 'review' && (
        <AccessReviewPanel
          currentUser={currentUser}
          refreshKey={users}
          onRevalidated={(message) => {
            setNotice(message);
            void load();
          }}
        />
      )}

      {view === 'tokens' && (
        <div className="space-y-4">
          <p className="text-sm text-slate-700">For a SIEM or another tool that collects evidence. A token can only read, and it stops working if its owner is turned off.</p>
          {revealedToken && (
            <Notice tone="warn" onDismiss={() => setRevealedToken(null)}>
              <p className="font-medium">Copy the token for {revealedToken.name} now. It is shown only once.</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <code className="select-all break-all font-mono text-xs">{revealedToken.bearer}</code>
                <button type="button" onClick={() => void copyRevealedToken()} className="btn btn-sm">
                  {copiedToken ? <Check /> : <Copy />}
                  {copiedToken ? 'Copied' : 'Copy token'}
                </button>
              </div>
            </Notice>
          )}
          {tokens.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
              <table className="stack-table w-full text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
                  <tr>
                    <th className="px-5 py-3 text-left">Token</th>
                    <th className="px-5 py-3 text-left">Can read</th>
                    <th className="px-5 py-3 text-left">Owner</th>
                    <th className="px-5 py-3 text-left">Expires</th>
                    <th className="px-5 py-3 text-left">Last used</th>
                    <th className="px-5 py-3 text-left">Status</th>
                    <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs text-slate-800">
                  {tokens.map((tok) => {
                    const isRevoked = Boolean(tok.revoked_at);
                    const isExpired = !isRevoked && new Date(tok.expires_at).getTime() < Date.now();
                    return (
                      <tr key={tok.id}>
                        <td className="px-5 py-3">
                          <div className="text-sm font-medium text-slate-900">{tok.name}</div>
                          <div className="font-mono text-2xs text-slate-600">{tok.prefix}...</div>
                        </td>
                        <td className="px-5 py-3 font-mono text-2xs">{tok.scopes.join(', ')}</td>
                        <td className="px-5 py-3">{tok.created_by_email}</td>
                        <td className="whitespace-nowrap px-5 py-3">{formatDateTime(tok.expires_at)}</td>
                        <td className="whitespace-nowrap px-5 py-3">{tok.last_used_at ? formatDateTime(tok.last_used_at) : 'Never'}</td>
                        <td className="px-5 py-3">
                          <StatusBadge status={isRevoked ? 'revoked' : isExpired ? 'expired' : 'active'} />
                        </td>
                        <td className="px-5 py-3 text-right">
                          {!isRevoked && (isAdmin || tok.created_by_id === currentUser.id) && (
                            <button type="button" onClick={() => void handleRevokeToken(tok)} className="btn btn-sm btn-warn">
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {showCreateToken && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowCreateToken(false);
          }}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="issue-token-title"
            className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-slate-200"
          >
            <DialogTitle id="issue-token-title" onClose={() => setShowCreateToken(false)}>Create an API token</DialogTitle>
            <p className="text-xs text-slate-600 mt-1">
              A token can read what you choose here, and change nothing.
            </p>
            <form onSubmit={handleCreateToken} className="mt-4 space-y-3.5">
              <label className="block">
                <span className="field-label">Name</span>
                <input
                  required
                  minLength={3}
                  maxLength={128}
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                  placeholder="Microsoft Sentinel"
                  className="field w-full"
                />
              </label>
              <fieldset>
                <legend className="field-label">What it may read</legend>
                <div className="space-y-2">
                  {AVAILABLE_SCOPES.map((sc) => (
                    <label
                      key={sc.id}
                      className="flex cursor-pointer items-start gap-2.5 py-1"
                    >
                      <input
                        type="checkbox"
                        checked={tokenScopes.includes(sc.id)}
                        onChange={() => toggleTokenScope(sc.id)}
                        className="mt-0.5 rounded border-slate-300 text-teal-700"
                      />
                      <div>
                        <div className="text-sm text-slate-900">{sc.hint}</div>
                        <div className="font-mono text-2xs text-slate-600">{sc.label}</div>
                      </div>
                    </label>
                  ))}
                </div>
              </fieldset>
              <label className="block">
                <span className="field-label">Days until it stops working (up to 365)</span>
                <input
                  type="number"
                  min={1}
                  max={365}
                  required
                  value={tokenDays}
                  onChange={(e) => setTokenDays(Number(e.target.value))}
                  className="field w-full"
                />
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateToken(false)}
                  className="btn"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                >
                  Create token
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showCreate && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowCreate(false);
          }}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="create-user-title"
            className="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-slate-200"
          >
            <DialogTitle id="create-user-title" onClose={() => setShowCreate(false)}>Add a user</DialogTitle>
            <form onSubmit={handleCreate} className="mt-4 space-y-3">
              <label className="block">
                <span className="field-label">Name</span>
                <input required value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Sam Walker" className="field w-full" />
              </label>
              <label className="block">
                <span className="field-label">Email</span>
                <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="sam.walker@organisation.com.au" className="field w-full" />
              </label>
              <label className="block">
                <span className="field-label">Role</span>
                <select value={role} onChange={(e) => setRole(e.target.value as Role)} className="field w-full">
                  <option value="operator">Operator</option>
                  <option value="approver">Approver</option>
                  <option value="auditor">Auditor</option>
                  <option value="admin">Admin</option>
                </select>
              </label>
              <div>
                <label htmlFor="new-user-password" className="field-label">Initial password (at least 15 characters)</label>
                <input id="new-user-password" autoComplete="new-password" type="password" required minLength={15} value={password} onChange={(e) => setPassword(e.target.value)} className="field w-full" />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowCreate(false)} className="btn">
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Add user
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {groupsOf && (
        <Dialog title={`Groups of ${groupsOf.display_name}`} onClose={() => setGroupsOf(null)}>
          {groupsOf.groups?.length ? (
            <>
              <p className="text-sm text-slate-700">
                Your identity provider sent these at the last sign-in. To give a group access to a target, or let it approve requests, write it as shown.
              </p>
              <ul className="mt-3 max-h-72 divide-y divide-slate-100 overflow-y-auto rounded-lg border border-slate-200 font-mono text-xs text-slate-800">
                {groupsOf.groups.map((group) => (
                  <li key={group} className="break-all px-3 py-2">
                    group:{group}
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <p className="text-sm text-slate-700">Your identity provider sent no groups at the last sign-in. It may need to be told to include them.</p>
          )}
        </Dialog>
      )}

      {resetUser && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={(e) => {
            if (e.target === e.currentTarget) setResetUser(null);
          }}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="reset-password-title"
            className="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-slate-200"
          >
            <DialogTitle id="reset-password-title" onClose={() => setResetUser(null)}>Reset password</DialogTitle>
            <p className="mt-1.5 text-sm text-slate-700">{resetUser.email} is signed out everywhere and needs this password to come back. API tokens that they made stop working.</p>
            <form onSubmit={handleResetPassword} className="mt-4 space-y-3">
              <div>
                <label htmlFor="reset-user-password" className="field-label">
                  New password (at least 15 characters)
                </label>
                <input
                  id="reset-user-password"
                  autoComplete="new-password"
                  type="password"
                  required
                  minLength={15}
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  className="field w-full"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setResetUser(null)}
                  className="btn"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={resetBusy}
                  className="btn btn-primary"
                >
                  {resetBusy ? 'Resetting...' : 'Reset password'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
