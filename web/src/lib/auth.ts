import { withParam } from './address';
import { APIError } from './api';

export interface LocalLoginDefaults {
  email: string;
  password: string;
}

/**
 * Returns pre-filled local sign-in credentials only when the backend explicitly
 * advertises evaluation demo mode. In production local or hybrid deployments,
 * credential inputs must start blank so real operators never accidentally submit
 * demo placeholders.
 */
export function initialLocalCredentials(demoMode: boolean): LocalLoginDefaults {
  if (demoMode) {
    return {
      email: 'alice.operator@acme.demo',
      password: 'sliprail-demo',
    };
  }
  return {
    email: '',
    password: '',
  };
}

/**
 * Normalises a 6-digit TOTP authenticator code by stripping whitespace and
 * hyphens that authenticator apps often insert for readability.
 */
export function normaliseTOTPCode(raw: string): string {
  return raw.replace(/[\s-]+/g, '').trim();
}

/**
 * Formats a retry window duration in seconds into concise Australian English text.
 */
export function formatRetryWait(seconds: number): string {
  const s = Math.max(1, Math.ceil(seconds));
  if (s < 60) {
    return `${s}s`;
  }
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return rem === 0 ? `${mins}m` : `${mins}m ${rem}s`;
}

/**
 * Formats authentication, lockout (HTTP 423), and rate-limit (HTTP 429) API errors
 * including server-supplied Retry-After windows when present.
 */
export function formatAuthError(err: unknown, fallback: string): string {
  if (err instanceof APIError) {
    const base = err.message || fallback;
    if (err.status === 429 && err.retryAfterSeconds && err.retryAfterSeconds > 0) {
      return `${base} (wait ${formatRetryWait(err.retryAfterSeconds)} before retrying)`;
    }
    if (err.status === 423 && err.retryAfterSeconds && err.retryAfterSeconds > 0) {
      return `${base} (retry after ${formatRetryWait(err.retryAfterSeconds)} or ask an administrator to unlock)`;
    }
    return base;
  }
  return err instanceof Error ? err.message : fallback;
}

/** The browser or tool behind a sign-in, as people would name it. */
export function describeClient(userAgent?: string): string {
  const ua = userAgent ?? '';
  if (/sliprail/i.test(ua)) return 'Sliprail command line';
  const browser = [
    [/Edg\//, 'Edge'],
    [/OPR\//, 'Opera'],
    [/Firefox\//, 'Firefox'],
    [/Chrome\//, 'Chrome'],
    [/Safari\//, 'Safari'],
  ].find(([pattern]) => (pattern as RegExp).test(ua))?.[1];
  const system = [
    [/iPhone|iPad/, 'iOS'],
    [/Android/, 'Android'],
    [/Mac OS X/, 'macOS'],
    [/Windows/, 'Windows'],
    [/Linux/, 'Linux'],
  ].find(([pattern]) => (pattern as RegExp).test(ua))?.[1];
  if (browser && system) return `${browser} on ${system}`;
  return (browser ?? system ?? 'Unknown browser') as string;
}

/** What a new password has ended, and what still works. */
export function describePasswordChange(change: { other_sessions_revoked: number; api_tokens_revoked: number; active_api_tokens: number }): string {
  const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n} ${many}`);
  return [
    'Password changed.',
    change.other_sessions_revoked > 0 && `You were signed out in ${count(change.other_sessions_revoked, 'other place', 'other places')}.`,
    change.api_tokens_revoked > 0 && `${count(change.api_tokens_revoked, 'API token was', 'API tokens were')} revoked.`,
    change.active_api_tokens > 0 && `${count(change.active_api_tokens, 'API token that you created still works', 'API tokens that you created still work')}.`,
  ]
    .filter(Boolean)
    .join(' ');
}

const SIGN_IN_PROBLEMS: Record<string, string> = {
  tenant: 'That account belongs to another organisation. Sign in with your work account for this one.',
  mfa: 'You need to sign in with MFA. Set it up with your identity provider, then try again.',
  'mfa-unknown': 'Your identity provider did not say whether you used MFA. Ask your administrator to have it send the amr claim.',
  email: 'Your identity provider has not confirmed your email address, so ask your administrator to check your account there.',
  account: 'Your email address belongs to another account in Sliprail. Ask an administrator for help.',
  suspended: 'Your account is suspended because it was not used or reviewed for a while. Ask an administrator to review it.',
  disabled: 'Your account is turned off. Ask an administrator.',
  refused: 'Your identity provider did not let you in. You may not be assigned to this application, so ask your administrator.',
  expired: 'That sign-in took too long, or was started in another browser. Try again.',
  provider: 'Your identity provider did not answer. Try again in a minute. The reason is in the server log.',
  failed: 'The sign-in did not work. Try again. If it keeps failing, an administrator can see the reason in the audit log, or in the log of the server.',
};

/** Why a sign-in at the identity provider failed, if the server has just sent the person back here because of it. */
export function describeSignInProblem(search: string): string {
  const problem = new URLSearchParams(search).get('signin');
  return problem === null ? '' : (SIGN_IN_PROBLEMS[problem] ?? SIGN_IN_PROBLEMS.failed);
}

/** Where to sign in at the identity provider. It brings people back to the page that they wanted to open. */
export function identityProviderSignIn(search: string): string {
  const page = withParam(search, 'signin', '', '');
  return `/api/v1/auth/oidc/login${page && `?page=${encodeURIComponent(`/${page}`)}`}`;
}
