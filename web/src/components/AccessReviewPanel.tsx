import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ACCESS_STATE_LABELS, canRevalidate, needsReview, reviewReason, sortReviews } from '../lib/accessReview';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/time';
import { createLatestRequestTracker } from '../lib/asyncGuard';
import type { AccessReviewReport, AccessReviewState, User } from '../types';
import { useActionDialog } from './ActionDialog';
import { RoleBadge } from './Badges';
import { Notice } from './Notice';

const STATE_DOTS: Record<AccessReviewState, string> = {
  overdue: 'bg-rose-600',
  suspended: 'bg-rose-600',
  due_soon: 'bg-amber-500',
  current: 'bg-emerald-600',
  disabled: 'bg-slate-300',
};

interface AccessReviewPanelProps {
  currentUser: User;
  /** Changes whenever the user list reloads, so both views stay in step. */
  refreshKey: unknown;
  onRevalidated: (message: string) => void;
}

export function AccessReviewPanel({ currentUser, refreshKey, onRevalidated }: AccessReviewPanelProps) {
  const dialog = useActionDialog();
  const [report, setReport] = useState<AccessReviewReport | null>(null);
  const [error, setError] = useState('');
  const [showAll, setShowAll] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const requests = useRef(createLatestRequestTracker());
  const isAdmin = currentUser.role === 'admin';

  const load = useCallback(async () => {
    const token = requests.current.next();
    try {
      const next = await api.getAccessReviews();
      if (!requests.current.isLatest(token)) return;
      setReport(next);
      setError('');
    } catch (err) {
      if (!requests.current.isLatest(token)) return;
      setError(err instanceof Error ? err.message : 'Failed to load the access review');
    }
  }, []);

  useEffect(() => {
    const tracker = requests.current;
    void load();
    return () => tracker.invalidate();
  }, [load, refreshKey]);

  const rows = useMemo(() => {
    const sorted = sortReviews(report?.reviews ?? []);
    return showAll ? sorted : sorted.filter(needsReview);
  }, [report, showAll]);
  const selectable = rows.filter((r) => canRevalidate(r, currentUser.id));
  const chosen = selectable.filter((r) => selected.includes(r.user_id));
  const allChosen = selectable.length > 0 && chosen.length === selectable.length;

  const handleRevalidate = async () => {
    const subject = chosen.length === 1 ? chosen[0].email : `${chosen.length} accounts`;
    const note = await dialog.prompt({
      title: `Confirm access for ${subject}`,
      description:
        'This restarts the time until the next review, and brings back suspended accounts. The audit log keeps your reason.',
      label: 'Why is it still needed?',
      placeholder: 'Still on the on-call roster',
      required: true,
      minLength: 10,
      maxLength: 500,
      confirmLabel: 'Confirm access',
    });
    if (!note) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.revalidateAccess(chosen.map((r) => r.user_id), note);
      setSelected([]);
      onRevalidated(
        res.users.length === 1 ? `Access confirmed for ${res.users[0].email}.` : `Access confirmed for ${res.users.length} accounts.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The access could not be confirmed. Try again.');
    } finally {
      setBusy(false);
    }
  };

  const policy = report?.policy;
  const limits = [
    policy && policy.inactivity_days > 0 ? `${policy.inactivity_days} days without a sign-in` : '',
    policy && policy.revalidation_days > 0 ? `${policy.revalidation_days} days without a review` : '',
  ].filter(Boolean);

  return (
    <section aria-label="Access review" className="space-y-4">
      <div className="flex min-h-9 flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-slate-700">
          {policy && (limits.length > 0 ? `Accounts are suspended after ${limits.join(' or ')}.` : 'Automatic suspension is turned off.')}
        </p>
        <div className="flex flex-wrap items-center gap-4">
          <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700">
            <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
            Show all accounts
          </label>
          {isAdmin && rows.length > 0 && (
            <button type="button" disabled={busy || chosen.length === 0} onClick={() => void handleRevalidate()} className="btn btn-primary">
              {chosen.length > 0 ? `Confirm access (${chosen.length})` : 'Confirm access'}
            </button>
          )}
        </div>
      </div>

      {error && (
        <Notice tone="bad">{error}</Notice>
      )}
      {!report ? (
        <p className="text-sm text-slate-600">{error ? 'The access review could not be loaded.' : 'Loading...'}</p>
      ) : rows.length === 0 ? (
        <p className="text-sm text-slate-600">No accounts need a review now.</p>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="stack-table w-full text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
              <tr>
                {isAdmin && (
                  <th className="w-10 px-5 py-2.5 text-left">
                    <input
                      type="checkbox"
                      aria-label="Select all listed accounts"
                      disabled={selectable.length === 0}
                      checked={allChosen}
                      onChange={() => setSelected(allChosen ? [] : selectable.map((r) => r.user_id))}
                    />
                  </th>
                )}
                <th className="text-left px-5 py-2.5">Account</th>
                <th className="text-left px-5 py-2.5">Role</th>
                <th className="text-left px-5 py-2.5">State</th>
                <th className="text-left px-5 py-2.5">Last confirmed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((r) => (
                <tr key={r.user_id}>
                  {isAdmin && (
                    <td className="px-5 py-2.5">
                      <input
                        type="checkbox"
                        aria-label={`Select ${r.email}`}
                        disabled={!canRevalidate(r, currentUser.id)}
                        title={r.user_id === currentUser.id ? 'Another administrator must review your access' : undefined}
                        checked={selected.includes(r.user_id)}
                        onChange={() =>
                          setSelected((prev) =>
                            prev.includes(r.user_id) ? prev.filter((id) => id !== r.user_id) : [...prev, r.user_id],
                          )
                        }
                      />
                    </td>
                  )}
                  <td className="px-5 py-2.5">
                    <div className="font-semibold text-slate-900">{r.display_name}</div>
                    <div className="text-xs text-slate-500">{r.email}</div>
                  </td>
                  <td className="px-5 py-2.5">
                    <RoleBadge role={r.role} />
                  </td>
                  <td className="px-5 py-2.5">
                    <span className="inline-flex items-center gap-2 text-xs text-slate-800">
                      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${STATE_DOTS[r.state]}`} />
                      {ACCESS_STATE_LABELS[r.state]}
                    </span>
                    <div className="text-xs text-slate-600 mt-1">{reviewReason(r)}</div>
                    {(r.active_api_tokens ?? 0) > 0 && needsReview(r) && (
                      <div className="text-xs text-amber-800 mt-0.5">
                        {r.state === 'suspended' ? 'Stopped' : 'Suspension would stop'} {r.active_api_tokens === 1 ? '1 API token' : `${r.active_api_tokens} API tokens`}
                      </div>
                    )}
                  </td>
                  <td className="px-5 py-2.5 text-xs text-slate-600">
                    <div>{formatDateTime(r.validated_at)}</div>
                    <div className="text-slate-500">{r.validated_by ? `by ${r.validated_by}` : 'When the account was created'}</div>
                    {r.validation_note && <div className="text-slate-500 max-w-xs break-words">{r.validation_note}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
