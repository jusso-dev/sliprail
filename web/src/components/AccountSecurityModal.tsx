import { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { encode } from 'uqr';
import { api } from '../lib/api';
import { createLatestRequestTracker } from '../lib/asyncGuard';
import { formatDateTime } from '../lib/time';
import { describeClient, describePasswordChange, formatAuthError, normaliseTOTPCode } from '../lib/auth';
import type { AuthSessionInfo, TOTPEnrolment, User } from '../types';
import { useActionDialog } from './ActionDialog';
import { Dialog } from './Dialog';
import { Tabs } from './Tabs';

interface AccountSecurityModalProps {
  user: User;
  onUserUpdated: (u: User) => void;
  onClose: () => void;
}

type SecurityTab = 'mfa' | 'password' | 'sessions';

export function AccountSecurityModal({ user, onUserUpdated, onClose }: AccountSecurityModalProps) {
  const dialog = useActionDialog();
  const local = user.auth_provider === 'local';
  const [tab, setTab] = useState<SecurityTab>(local ? 'mfa' : 'sessions');
  const [mfaEnrol, setMfaEnrol] = useState<TOTPEnrolment | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaError, setMfaError] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState('');
  const [pwNotice, setPwNotice] = useState('');
  const [revokeTokens, setRevokeTokens] = useState(false);
  const makesTokens = user.role === 'admin' || user.role === 'auditor';

  const [sessions, setSessions] = useState<AuthSessionInfo[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [sessionsError, setSessionsError] = useState('');
  const sessionsReqRef = useRef(createLatestRequestTracker());
  const [copied, setCopied] = useState(false);

  const copyKey = async (key: string) => {
    try {
      await navigator.clipboard.writeText(key);
      setCopied(true);
    } catch {
      // The browser may refuse, and the key can still be selected.
    }
  };

  useEffect(() => {
    const tracker = sessionsReqRef.current;
    return () => tracker.invalidate();
  }, []);

  useEffect(() => {
    if (tab !== 'mfa' || user.totp_enabled || mfaEnrol) return;
    let cancelled = false;
    setMfaBusy(true);
    setMfaError('');
    void api
      .enrollMFA()
      .then((res) => {
        if (!cancelled) setMfaEnrol(res.enrolment);
      })
      .catch((err) => {
        if (!cancelled) setMfaError(err instanceof Error ? err.message : 'The setup could not start. Close this window and try again.');
      })
      .finally(() => {
        if (!cancelled) setMfaBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tab, user.totp_enabled, mfaEnrol]);

  const loadOwnSessions = async () => {
    const reqToken = sessionsReqRef.current.next();
    setSessionsLoading(true);
    setSessionsError('');
    try {
      const res = await api.listOwnSessions();
      if (!sessionsReqRef.current.isLatest(reqToken)) return;
      setSessions(res.sessions);
    } catch (err) {
      if (!sessionsReqRef.current.isLatest(reqToken)) return;
      setSessionsError(err instanceof Error ? err.message : 'The list could not be loaded. Try again.');
    } finally {
      if (sessionsReqRef.current.isLatest(reqToken)) {
        setSessionsLoading(false);
      }
    }
  };

  useEffect(() => {
    if (tab === 'sessions') {
      void loadOwnSessions();
    }
  }, [tab]);

  const handleConfirmMFA = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaError('');
    setMfaBusy(true);
    try {
      const res = await api.confirmMFA(normaliseTOTPCode(mfaCode));
      onUserUpdated(res.user);
      setMfaCode('');
      setMfaEnrol(null);
    } catch (err) {
      setMfaError(formatAuthError(err, 'That code is not right. Wait for the next one and try again.'));
    } finally {
      setMfaBusy(false);
    }
  };

  const handleDisableMFA = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaError('');
    setMfaBusy(true);
    try {
      const res = await api.disableMFA({ code: normaliseTOTPCode(mfaCode) });
      onUserUpdated(res.user);
      setMfaCode('');
    } catch (err) {
      setMfaError(formatAuthError(err, 'MFA could not be turned off. Try again.'));
    } finally {
      setMfaBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError('');
    setPwNotice('');
    if (newPassword.length < 15) {
      setPwError('Use at least 15 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('The two new passwords are not the same.');
      return;
    }
    setPwBusy(true);
    try {
      const res = await api.changeOwnPassword(currentPassword, newPassword, revokeTokens);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setRevokeTokens(false);
      setPwNotice(describePasswordChange(res));
    } catch (err) {
      setPwError(formatAuthError(err, 'The password could not be changed. Try again.'));
    } finally {
      setPwBusy(false);
    }
  };

  const handleRevokeSession = async (s: AuthSessionInfo) => {
    if (s.current) {
      const confirmed = await dialog.confirm({
        title: 'Sign out here?',
        description: 'This is the browser that you are using now.',
        confirmLabel: 'Sign out',
        tone: 'warning',
      });
      if (!confirmed) return;
    }
    setSessionsError('');
    try {
      await api.revokeOwnSession(s.id);
      if (s.current) {
        window.location.reload();
        return;
      }
      await loadOwnSessions();
    } catch (err) {
      setSessionsError(err instanceof Error ? err.message : 'That sign-in could not be ended. Try again.');
    }
  };

  const problem = (text: string) => (
    <p role="alert" className="text-sm text-rose-700">
      {text}
    </p>
  );

  return (
    <Dialog title={local ? 'Password and MFA' : 'Where you are signed in'} onClose={onClose}>
      {local && (
        <div className="mb-5">
          <Tabs
            label="Parts of your account"
            tabs={[
              { id: 'mfa', label: 'MFA' },
              { id: 'password', label: 'Password' },
              { id: 'sessions', label: 'Where you are signed in' },
            ]}
            value={tab}
            onChange={setTab}
          />
        </div>
      )}

      {tab === 'mfa' &&
        (user.totp_enabled ? (
          <form onSubmit={handleDisableMFA} className="space-y-4">
            <p className="text-sm text-slate-700">MFA is on. To turn it off, for example to move to a new phone, enter a code from your authenticator app.</p>
            <CodeField value={mfaCode} onChange={setMfaCode} />
            {mfaError && problem(mfaError)}
            <div className="flex justify-end">
              <button type="submit" disabled={mfaBusy} className="btn btn-warn">
                {mfaBusy ? 'Turning off...' : 'Turn off MFA'}
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleConfirmMFA} className="space-y-4">
            <div className="grid gap-5 sm:grid-cols-[10rem_minmax(0,1fr)]">
              {mfaEnrol ? <SetupCode uri={mfaEnrol.otpauth_uri} /> : <div className="h-40 w-40 rounded-lg bg-slate-100" />}
              <div className="space-y-4">
                <p className="text-sm text-slate-700">Scan this with an authenticator app, such as Microsoft Authenticator or 1Password. Then enter the code that it shows.</p>
                <CodeField value={mfaCode} onChange={setMfaCode} />
              </div>
            </div>
            {mfaEnrol && (
              <details className="text-sm text-slate-700">
                <summary className="cursor-pointer font-medium text-teal-800">Can't scan it?</summary>
                <p className="mt-2">Choose to enter a key in your app, and type this one:</p>
                <div className="mt-1.5 flex items-center gap-2">
                  <code className="min-w-0 flex-1 select-all break-all rounded-lg bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900">{mfaEnrol.secret}</code>
                  <button type="button" onClick={() => void copyKey(mfaEnrol.secret)} className="btn btn-sm">
                    {copied ? <Check /> : <Copy />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </details>
            )}
            {mfaError && problem(mfaError)}
            <div className="flex justify-end">
              <button type="submit" disabled={mfaBusy || !mfaEnrol} className="btn btn-primary">
                {mfaBusy && mfaEnrol ? 'Checking...' : 'Turn on MFA'}
              </button>
            </div>
          </form>
        ))}

      {tab === 'password' && (
        <form onSubmit={handleChangePassword} className="space-y-4">
          <label className="block">
            <span className="field-label">Current password</span>
            <input required type="password" autoComplete="current-password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} className="field w-full" />
          </label>
          <label className="block">
            <span className="field-label">New password (at least 15 characters)</span>
            <input required type="password" minLength={15} autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="field w-full" />
          </label>
          <label className="block">
            <span className="field-label">New password again</span>
            <input required type="password" minLength={15} autoComplete="new-password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} className="field w-full" />
          </label>
          {makesTokens && (
            <label className="flex items-start gap-2 text-sm text-slate-800">
              <input type="checkbox" checked={revokeTokens} onChange={(e) => setRevokeTokens(e.target.checked)} className="mt-1" />
              Also revoke the API tokens that I created. Choose this if someone else may know your password.
            </label>
          )}
          {pwError && problem(pwError)}
          {pwNotice && (
            <p role="status" className="text-sm text-slate-900">
              {pwNotice}
            </p>
          )}
          <div className="flex items-center justify-between gap-4">
            <p className="text-xs text-slate-600">This signs you out everywhere else.</p>
            <button type="submit" disabled={pwBusy} className="btn btn-primary">
              {pwBusy ? 'Changing...' : 'Change password'}
            </button>
          </div>
        </form>
      )}

      {tab === 'sessions' && (
        <>
          {sessionsError && problem(sessionsError)}
          {sessionsLoading && sessions.length === 0 && <p className="text-sm text-slate-600">Loading...</p>}
          <ul className="max-h-[26rem] divide-y divide-slate-200 overflow-y-auto">
            {sessions.map((s) => (
              <li key={s.id} className="flex items-center justify-between gap-4 py-3">
                <div className="min-w-0">
                  <p className="text-sm font-medium text-slate-900" title={s.user_agent}>
                    {describeClient(s.user_agent)}
                    {s.current && <span className="font-normal text-slate-600"> (this one)</span>}
                  </p>
                  <p className="text-xs text-slate-600">
                    {s.client_ip ? `${s.client_ip}, last used ` : 'Last used '}
                    {formatDateTime(s.last_active_at)}
                  </p>
                </div>
                <button type="button" onClick={() => void handleRevokeSession(s)} className="btn btn-sm btn-warn">
                  Sign out
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </Dialog>
  );
}

function CodeField({ value, onChange }: { value: string; onChange: (next: string) => void }) {
  return (
    <label className="block">
      <span className="field-label">6-digit code</span>
      <input
        required
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={8}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="123456"
        className="field w-40 font-mono tracking-[0.15em]"
      />
    </label>
  );
}

/** The setup link as a QR code. It is drawn here, so the secret does not leave the browser. */
function SetupCode({ uri }: { uri: string }) {
  const path = useMemo(() => {
    const { data } = encode(uri, { ecc: 'M', border: 0 });
    return { size: data.length, d: data.flatMap((row, y) => row.flatMap((dark, x) => (dark ? [`M${x} ${y}h1v1h-1z`] : []))).join('') };
  }, [uri]);
  return (
    <svg role="img" aria-label="QR code to set up MFA" viewBox={`-2 -2 ${path.size + 4} ${path.size + 4}`} shapeRendering="crispEdges" className="h-40 w-40 bg-white text-slate-950">
      <path d={path.d} fill="currentColor" />
    </svg>
  );
}
