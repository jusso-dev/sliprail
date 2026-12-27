import { describe, expect, it } from 'vitest';
import { APIError } from './api';
import { describePasswordChange, describeSignInProblem, formatAuthError, identityProviderSignIn, formatRetryWait, initialLocalCredentials, normaliseTOTPCode } from './auth';

describe('initialLocalCredentials', () => {
  it('prefills evaluation demo operator credentials only when demoMode is true', () => {
    expect(initialLocalCredentials(true)).toEqual({
      email: 'alice.operator@acme.demo',
      password: 'sliprail-demo',
    });
  });

  it('starts blank when demoMode is false so production sign-in never exposes demo defaults', () => {
    expect(initialLocalCredentials(false)).toEqual({
      email: '',
      password: '',
    });
  });
});

describe('normaliseTOTPCode', () => {
  it('strips spaces and dashes inserted by authenticator apps', () => {
    expect(normaliseTOTPCode(' 123 456 ')).toBe('123456');
    expect(normaliseTOTPCode('123-456')).toBe('123456');
    expect(normaliseTOTPCode('654321')).toBe('654321');
  });
});

describe('formatRetryWait and formatAuthError', () => {
  it('formats short and multi-minute retry windows cleanly', () => {
    expect(formatRetryWait(45)).toBe('45s');
    expect(formatRetryWait(120)).toBe('2m');
    expect(formatRetryWait(190)).toBe('3m 10s');
  });

  it('surfaces Retry-After guidance on HTTP 429 and HTTP 423 API errors', () => {
    const rateErr = new APIError(429, 'too many failed sign-in attempts', false, 65);
    expect(formatAuthError(rateErr, 'Sign-in failed')).toContain('wait 1m 5s before retrying');

    const lockErr = new APIError(423, 'account locked', false, 900);
    expect(formatAuthError(lockErr, 'Sign-in failed')).toContain('retry after 15m');

    const plainErr = new APIError(401, 'invalid email or password');
    expect(formatAuthError(plainErr, 'Sign-in failed')).toBe('invalid email or password');
  });
});

describe('describePasswordChange', () => {
  it('says what ended and what still works', () => {
    expect(describePasswordChange({ other_sessions_revoked: 0, api_tokens_revoked: 0, active_api_tokens: 0 })).toBe('Password changed.');
    expect(describePasswordChange({ other_sessions_revoked: 1, api_tokens_revoked: 0, active_api_tokens: 2 })).toBe(
      'Password changed. You were signed out in 1 other place. 2 API tokens that you created still work.',
    );
    expect(describePasswordChange({ other_sessions_revoked: 2, api_tokens_revoked: 1, active_api_tokens: 0 })).toBe(
      'Password changed. You were signed out in 2 other places. 1 API token was revoked.',
    );
  });
});

describe('signing in at the identity provider', () => {
  it('explains a problem in our own words, never in those of the address', () => {
    expect(describeSignInProblem('')).toBe('');
    expect(describeSignInProblem('?tab=requests')).toBe('');
    expect(describeSignInProblem('?signin=mfa')).toMatch(/MFA/);
    expect(describeSignInProblem('?signin=Call+this+number')).toMatch(/did not work/);
  });

  it('comes back to the page that was asked for', () => {
    expect(identityProviderSignIn('')).toBe('/api/v1/auth/oidc/login');
    expect(identityProviderSignIn('?signin=mfa')).toBe('/api/v1/auth/oidc/login');
    expect(identityProviderSignIn('?tab=requests&signin=expired')).toBe('/api/v1/auth/oidc/login?page=%2F%3Ftab%3Drequests');
  });
});
