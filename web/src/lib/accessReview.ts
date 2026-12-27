import type { AccessReview, AccessReviewState } from '../types';

const STATE_ORDER: Record<AccessReviewState, number> = {
  overdue: 0,
  suspended: 1,
  due_soon: 2,
  current: 3,
  disabled: 4,
};

export const ACCESS_STATE_LABELS: Record<AccessReviewState, string> = {
  overdue: 'Overdue',
  suspended: 'Suspended',
  due_soon: 'Due soon',
  current: 'Current',
  disabled: 'Turned off',
};

export function needsReview(review: AccessReview): boolean {
  return review.state === 'overdue' || review.state === 'suspended' || review.state === 'due_soon';
}

/** Orders accounts most urgent first, then by email. */
export function sortReviews(reviews: AccessReview[]): AccessReview[] {
  return [...reviews].sort(
    (a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state] || a.email.localeCompare(b.email),
  );
}

/** An administrator cannot revalidate themselves, or an account another administrator disabled. */
export function canRevalidate(review: AccessReview, currentUserId: string): boolean {
  return review.user_id !== currentUserId && review.state !== 'disabled';
}

/** Explains in one line why an account is in its current state. */
export function reviewReason(review: AccessReview, now: Date = new Date()): string {
  if (review.state === 'disabled') return 'Turned off by an administrator';
  if (review.state === 'suspended') {
    return review.disabled_reason === 'revalidation_overdue'
      ? 'Nobody confirmed the access in time'
      : 'No recent sign-in';
  }
  if (review.state === 'overdue') {
    if (review.sole_admin) return 'Kept on, because no other administrator signs in. Ask a second administrator to sign in and review it.';
    return review.overdue_for === 'revalidation_overdue' ? 'Nobody confirmed the access in time' : 'Inactivity limit passed';
  }
  if (review.state === 'due_soon') {
    const inactivity = daysUntil(review.inactivity_due_at, now);
    const revalidation = daysUntil(review.revalidation_due_at, now);
    return inactivity <= revalidation
      ? `Suspends in ${formatDays(inactivity)} without a sign-in`
      : `Needs a review in ${formatDays(revalidation)}`;
  }
  if (!review.last_sign_in_at) return 'Never signed in';
  return review.inactive_days === 0 ? 'Signed in today' : `Last signed in ${formatDays(review.inactive_days)} ago`;
}

function daysUntil(due: string | undefined, now: Date): number {
  if (!due) return Number.POSITIVE_INFINITY;
  return Math.max(0, Math.ceil((new Date(due).getTime() - now.getTime()) / 86_400_000));
}

function formatDays(days: number): string {
  return days === 1 ? '1 day' : `${days} days`;
}
