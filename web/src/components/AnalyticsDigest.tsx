import { computeChartBarPercent, formatLatency, shortDayLabel } from '../lib/analytics';
import type { AccessAnalytics, Protocol } from '../types';
import { ProtocolBadge, TierBadge } from './Badges';

interface AnalyticsDigestProps {
  analytics: AccessAnalytics;
  onJumpToRequests: () => void;
  /** Set if this person can look at everyone's sessions. */
  onJumpToAlerts?: () => void;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function AnalyticsDigest({ analytics, onJumpToRequests, onJumpToAlerts }: AnalyticsDigestProps) {
  if (analytics.requests_in_window + analytics.sessions_in_window === 0) return null;
  const most = Math.max(1, ...analytics.daily.map((d) => Math.max(d.requests, d.sessions)));
  const facts: [string, string][] = [
    ...(analytics.approval_latency_median_seconds > 0 ? ([['Typical time to approve', formatLatency(analytics.approval_latency_median_seconds)]] as [string, string][]) : []),
    ['Command alerts', String(analytics.flagged_commands_in_window)],
    ['Emergency access', analytics.break_glass_count === 0 ? 'Not used' : `Used ${analytics.break_glass_count === 1 ? 'once' : `${analytics.break_glass_count} times`}`],
  ];

  return (
    <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
      <section aria-labelledby="activity-heading" className="rounded-xl border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 px-5 pt-4">
          <h2 id="activity-heading" className="section-title">
            Last {analytics.window_days} days
          </h2>
          <div className="flex items-center gap-5 text-xs text-slate-600">
            <span className="inline-flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-xs bg-teal-700" />
              {plural(analytics.requests_in_window, 'request')}
            </span>
            <span className="inline-flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-xs bg-slate-400" />
              {plural(analytics.sessions_in_window, 'session')}
            </span>
          </div>
        </div>
        <div className="flex gap-3 px-5 pb-4 pt-5">
          <div aria-hidden="true" className="flex h-36 flex-col justify-between text-right text-2xs tabular-nums text-slate-500">
            <span className="-translate-y-1/2">{most}</span>
            <span className="translate-y-1/2">0</span>
          </div>
          <div className="min-w-0 flex-1">
            <div className="grid h-36 items-end gap-1 border-b border-t border-b-slate-300 border-t-slate-100" style={{ gridTemplateColumns: `repeat(${analytics.daily.length}, minmax(0, 1fr))` }}>
              {analytics.daily.map((day) => (
                <div
                  key={day.date}
                  title={`${shortDayLabel(day.date)}: ${plural(day.requests, 'request')}, ${plural(day.sessions, 'session')}, ${plural(day.flagged_commands, 'alert')}`}
                  className="flex h-full items-end justify-center gap-0.5 hover:bg-slate-50"
                >
                  <div className="w-3.5 rounded-t-xs bg-teal-700" style={{ height: `${computeChartBarPercent(day.requests, most)}%` }} />
                  <div className="w-3.5 rounded-t-xs bg-slate-400" style={{ height: `${computeChartBarPercent(day.sessions, most)}%` }} />
                </div>
              ))}
            </div>
            <div className="mt-2 grid gap-1 text-center text-2xs tabular-nums text-slate-500" style={{ gridTemplateColumns: `repeat(${analytics.daily.length}, minmax(0, 1fr))` }}>
              {analytics.daily.map((day) => (
                <span key={day.date}>{shortDayLabel(day.date)}</span>
              ))}
            </div>
          </div>
        </div>
        <dl className="grid gap-x-6 gap-y-2 border-t border-slate-200 px-5 py-3.5 text-xs sm:grid-cols-3">
          {facts.map(([name, value]) => (
            <div key={name}>
              <dt className="text-slate-600">{name}</dt>
              <dd className="mt-0.5 text-sm font-medium text-slate-900">
                {value}
                {name === 'Command alerts' && value !== '0' && onJumpToAlerts && (
                  <button type="button" onClick={onJumpToAlerts} className="ml-2 cursor-pointer font-medium text-teal-800 underline underline-offset-2 hover:text-teal-900">
                    Open sessions
                  </button>
                )}
              </dd>
            </div>
          ))}
        </dl>
        {analytics.pending_overdue_count > 0 && (
          <p className="border-t border-slate-200 px-5 py-3 text-sm text-slate-700">
            {plural(analytics.pending_overdue_count, 'request has', 'requests have')} waited over 30 minutes.{' '}
            <button type="button" onClick={onJumpToRequests} className="cursor-pointer font-medium text-teal-800 underline underline-offset-2 hover:text-teal-900">
              Open requests
            </button>
          </p>
        )}
      </section>

      <section aria-labelledby="used-heading" className="rounded-xl border border-slate-200 bg-white">
        <h2 id="used-heading" className="px-5 pt-4 section-title">
          Most used targets
        </h2>
        {analytics.top_targets.length === 0 ? (
          <p className="px-5 pb-5 pt-2 text-sm text-slate-600">Nobody has connected in this time.</p>
        ) : (
          <ul className="mt-2 divide-y divide-slate-100">
            {analytics.top_targets.slice(0, 4).map((t) => (
              <li key={t.target_id} className="flex items-center gap-3 px-5 py-2.5">
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium text-slate-900">{t.target_name}</span>
                  <span className="block text-xs text-slate-500">
                    {plural(t.request_count, 'request')}, {plural(t.session_count, 'session')}
                  </span>
                </span>
                <ProtocolBadge protocol={t.protocol as Protocol} />
                <TierBadge tier={t.eam_tier} />
              </li>
            ))}
          </ul>
        )}
        {analytics.top_principals.length > 0 && (
          <>
          <h2 className="section-title border-t border-slate-200 px-5 pt-4">Most active people</h2>
          <ul className="mt-2 divide-y divide-slate-100 pb-1">
            {analytics.top_principals.slice(0, 3).map((p) => (
              <li key={p.user_email} className="px-5 py-2.5">
                <span className="block truncate text-sm text-slate-900">{p.user_email}</span>
                <span className="block text-xs text-slate-500">
                  {plural(p.request_count, 'request')}, {plural(p.session_count, 'session')}
                </span>
              </li>
            ))}
          </ul>
          </>
        )}
      </section>
    </div>
  );
}
