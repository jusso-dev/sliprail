import { describe, expect, it } from 'vitest';
import type { AccessReview } from '../types';
import { canRevalidate, needsReview, reviewReason, sortReviews } from './accessReview';

const now = new Date('2026-12-26T00:00:00Z');

function makeReview(overrides: Partial<AccessReview> = {}): AccessReview {
  return {
    user_id: 'u-1',
    email: 'alice@acme.au',
    display_name: 'Alice',
    role: 'operator',
    auth_provider: 'local',
    enabled: true,
    state: 'current',
    last_sign_in_at: '2026-12-25T00:00:00Z',
    inactive_days: 1,
    inactivity_due_at: '2027-02-08T00:00:00Z',
    validated_at: '2026-06-01T00:00:00Z',
    revalidation_due_at: '2027-06-01T00:00:00Z',
    ...overrides,
  };
}

describe('access review helpers', () => {
  it('puts the most urgent accounts first', () => {
    const states = ['disabled', 'current', 'due_soon', 'suspended', 'overdue'] as const;
    const sorted = sortReviews(states.map((state, i) => makeReview({ user_id: String(i), state })));
    expect(sorted.map((r) => r.state)).toEqual(['overdue', 'suspended', 'due_soon', 'current', 'disabled']);
    expect(sorted.filter(needsReview)).toHaveLength(3);
  });

  it('refuses self-revalidation and accounts an administrator disabled', () => {
    expect(canRevalidate(makeReview(), 'u-2')).toBe(true);
    expect(canRevalidate(makeReview({ state: 'suspended', enabled: false }), 'u-2')).toBe(true);
    expect(canRevalidate(makeReview(), 'u-1')).toBe(false);
    expect(canRevalidate(makeReview({ state: 'disabled', enabled: false }), 'u-2')).toBe(false);
  });

  it('explains whichever limit falls due first', () => {
    expect(reviewReason(makeReview({ state: 'due_soon', inactivity_due_at: '2026-12-27T00:00:00Z' }), now)).toBe(
      'Suspends in 1 day without a sign-in',
    );
    expect(reviewReason(makeReview({ state: 'due_soon', revalidation_due_at: '2027-01-05T00:00:00Z' }), now)).toBe(
      'Needs a review in 10 days',
    );
    // With the inactivity limit turned off, only revalidation applies.
    expect(
      reviewReason(
        makeReview({ state: 'due_soon', inactivity_due_at: undefined, revalidation_due_at: '2027-01-05T00:00:00Z' }),
        now,
      ),
    ).toBe('Needs a review in 10 days');
  });

  it('explains suspended, overdue and current accounts', () => {
    expect(reviewReason(makeReview({ state: 'suspended', disabled_reason: 'inactivity' }))).toBe('No recent sign-in');
    expect(reviewReason(makeReview({ state: 'suspended', disabled_reason: 'revalidation_overdue' }))).toBe('Nobody confirmed the access in time');
    expect(reviewReason(makeReview({ state: 'overdue', overdue_for: 'inactivity', sole_admin: true }))).toContain('no other administrator signs in');
    expect(reviewReason(makeReview({ inactive_days: 0 }))).toBe('Signed in today');
    expect(reviewReason(makeReview({ inactive_days: 40, last_sign_in_at: undefined }))).toBe('Never signed in');
  });
});
