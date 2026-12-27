import { useEffect, useState, type MouseEvent } from 'react';
import { Download, Eye, Play, Search, ShieldCheck } from 'lucide-react';
import { Notice } from './Notice';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { formatRemaining } from '../lib/asciicast';
import { formatDateTime } from '../lib/time';
import { useServerList } from '../lib/useServerList';
import type { PAMSession, User } from '../types';
import { useActionDialog } from './ActionDialog';
import { ProtocolBadge, StatusBadge } from './Badges';
import { CommandRules } from './CommandRules';
import { ListEnd } from './ListEnd';
import { PageHeader } from './PageHeader';
import { SessionSearch } from './SessionSearch';
import { Tabs } from './Tabs';

interface SessionsViewProps {
  user: User;
  /** Changes when the console refreshes. */
  refreshed: number;
  onRefresh: () => void;
  onOpenPlayback: (sessionId: string, seekSeconds?: number) => void;
  onWatchLive: (sessionId: string) => void;
}

const VIEWS = ['list', 'search', 'rules'] as const;
type RecordingCheck = Awaited<ReturnType<typeof api.verifyAllRecordings>>['report'];

export function SessionsView({ user, refreshed, onRefresh, onOpenPlayback, onWatchLive }: SessionsViewProps) {
  const canReview = user.role !== 'operator';
  const [view, setView] = useUrlState<(typeof VIEWS)[number]>('view', 'list', VIEWS);

  if (!canReview) {
    return (
      <div className="space-y-5">
        <PageHeader title="Sessions" />
        <SessionList user={user} refreshed={refreshed} onRefresh={onRefresh} onOpenPlayback={onOpenPlayback} onWatchLive={onWatchLive} />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader title="Sessions" />
      <Tabs
        label="Parts of this page"
        tabs={[
          { id: 'list', label: 'All sessions' },
          { id: 'search', label: 'Search recordings' },
          { id: 'rules', label: 'Command rules' },
        ]}
        value={view}
        onChange={setView}
      />
      {view === 'list' && <SessionList user={user} refreshed={refreshed} onRefresh={onRefresh} onOpenPlayback={onOpenPlayback} onWatchLive={onWatchLive} />}
      {view === 'search' && <SessionSearch onOpenPlayback={onOpenPlayback} />}
      {view === 'rules' && <CommandRules canEdit={user.role === 'admin'} />}
    </div>
  );
}

function SessionList({ user, refreshed, onRefresh, onOpenPlayback, onWatchLive }: SessionsViewProps) {
  const dialog = useActionDialog();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [error, setError] = useState('');
  const [status, setStatus] = useUrlState<string>('status', 'all', ['active', 'ended', 'killed', 'expired', 'failed']);
  const [protocol, setProtocol] = useUrlState<string>('protocol', 'all', ['ssh', 'rdp', 'kubernetes', 'cloud_cli']);
  const [alerts, setAlerts] = useUrlState<'any' | 'yes'>('alerts', 'any');
  const [query, setQuery] = useUrlState<string>('q', '');
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState<RecordingCheck | null>(null);

  const canEnd = user.role === 'approver' || user.role === 'admin';
  const canReview = user.role !== 'operator';
  const canCheck = user.role === 'auditor' || user.role === 'admin';

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  const filters = JSON.stringify([status, protocol, alerts, query.trim()]);
  const list = useServerList(
    async (limit) => {
      const res = await api.listSessions({
        status: status === 'all' ? '' : status,
        protocol: protocol === 'all' ? '' : protocol,
        alerts: alerts === 'yes',
        q: query.trim(),
        limit,
      });
      return { rows: res.sessions, more: res.more };
    },
    filters,
    refreshed,
  );
  const filtering = filters !== JSON.stringify(['all', 'all', 'any', '']);
  const chosen = new URLSearchParams(
    Object.entries({ status: status === 'all' ? '' : status, protocol: protocol === 'all' ? '' : protocol, alerts: alerts === 'yes' ? '1' : '', q: query.trim() }).filter(([, value]) => value),
  ).toString();
  const exportHref = `/api/v1/sessions/export${chosen && `?${chosen}`}`;

  const end = async (ses: PAMSession) => {
    setError('');
    const reason = await dialog.prompt({
      title: `End the session on ${ses.target_name}?`,
      description: `${ses.user_email} is disconnected at once and sees your reason. The recording is kept.`,
      label: 'Reason (optional)',
      placeholder: 'What you saw',
      maxLength: 500,
      confirmLabel: 'End session',
      tone: 'danger',
    });
    if (reason === null) return;
    try {
      await api.killSession(ses.id, reason);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The session could not be ended. Try again.');
    }
  };

  const checkRecordings = async () => {
    setChecking(true);
    setError('');
    try {
      setChecked((await api.verifyAllRecordings()).report);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The recordings could not be checked. Try again.');
    } finally {
      setChecking(false);
    }
  };

  const openRow = (e: MouseEvent, ses: PAMSession) => {
    if ((e.target as HTMLElement).closest('button, a')) return;
    if (window.getSelection()?.toString()) return; // someone is copying text
    onOpenPlayback(ses.id);
  };

  return (
    <div className="space-y-4">
      {checked && (
        <div role="status" className="rounded-xl border border-slate-200 bg-white px-5 py-3.5 text-sm">
          <div className="flex items-start justify-between gap-4">
            <p className="flex items-baseline gap-2 text-slate-900">
              <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${checked.all_intact ? 'bg-emerald-600' : 'bg-rose-600'}`} />
              <span>{checked.all_intact ? `No recording was changed. ${checked.verified} checked.` : `${checked.corrupted} changed and ${checked.missing} missing, of ${checked.total_with_digest} recordings.`}</span>
            </p>
            <button type="button" onClick={() => setChecked(null)} className="cursor-pointer text-xs font-medium text-slate-600 hover:text-slate-900">
              Dismiss
            </button>
          </div>
          {checked.findings.length > 0 && (
            <ul className="mt-2 space-y-1 pl-4 text-xs text-slate-700">
              {checked.findings.map((f) => (
                <li key={f.session_id}>
                  {f.target_name}, {f.user_email}, {formatDateTime(f.started_at)}: {f.detail}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {(error || list.error) && (
        <Notice tone="bad">{error || list.error}</Notice>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1">
          <Search aria-hidden="true" className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input type="search" aria-label="Filter sessions" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Target, person, or reason" className="field w-full pl-9" />
        </div>
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} className="field">
          <option value="all">Any status</option>
          <option value="active">Active</option>
          <option value="ended">Ended</option>
          <option value="killed">Ended early</option>
          <option value="expired">Expired</option>
          <option value="failed">Failed</option>
        </select>
        <select aria-label="Type" value={protocol} onChange={(e) => setProtocol(e.target.value)} className="field">
          <option value="all">Any type</option>
          <option value="ssh">SSH</option>
          <option value="rdp">RDP</option>
          <option value="kubernetes">Kubernetes</option>
          <option value="cloud_cli">Cloud CLI</option>
        </select>
        <select aria-label="Alerts" value={alerts} onChange={(e) => setAlerts(e.target.value as 'any' | 'yes')} className="field">
          <option value="any">With or without alerts</option>
          <option value="yes">With alerts</option>
        </select>
        {canCheck && (
          <button type="button" disabled={checking} onClick={() => void checkRecordings()} title="Compare every recording with the hash that was made when it ended" className="btn">
            <ShieldCheck />
            {checking ? 'Checking...' : 'Check recordings'}
          </button>
        )}
        {canReview && (
          <a href={exportHref} title={filtering ? 'Only the sessions that match' : undefined} className="btn">
            <Download />
            Export CSV
          </a>
        )}
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
        <table className="stack-table w-full text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
            <tr>
              <th className="px-5 py-3 text-left">Target</th>
              <th className="px-5 py-3 text-left">Person and reason</th>
              <th className="px-5 py-3 text-left">Status</th>
              <th className="px-5 py-3 text-left">Commands</th>
              <th className="px-5 py-3 text-left">Started</th>
              <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {list.rows?.map((ses) => {
              const live = ses.status === 'active';
              const playable = ses.has_recording && !live;
              return (
                <tr key={ses.id} onClick={playable ? (e) => openRow(e, ses) : undefined} className={playable ? 'cursor-pointer hover:bg-slate-50' : ''}>
                  <td className="px-5 py-3">
                    <div className="font-medium text-slate-900">{ses.target_name}</div>
                    <ProtocolBadge protocol={ses.protocol} />
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-800">
                    {ses.user_email}
                    {ses.reason && <div className="line-clamp-2 max-w-72 break-words text-slate-600">{ses.reason}</div>}
                    {ses.ticket_ref && <div className="font-mono text-2xs text-slate-600">{ses.ticket_ref}</div>}
                  </td>
                  <td className="px-5 py-3">
                    <StatusBadge status={ses.status} />
                    {live && <div className="pl-4 text-xs text-slate-600 tabular-nums">{formatRemaining(ses.expires_at, nowMs)} left</div>}
                    {ses.termination_reason && <div className="max-w-xs pl-4 text-xs text-slate-600">{ses.termination_reason}</div>}
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-800 tabular-nums">
                    {ses.command_count > 0 ? ses.command_count : 'None'}
                    <span className="wide:hidden">{ses.command_count === 1 ? ' command' : ' commands'}</span>
                    {(ses.flagged_command_count ?? 0) > 0 && (
                      <div className="font-medium text-rose-700">{ses.flagged_command_count === 1 ? '1 alert' : `${ses.flagged_command_count} alerts`}</div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-800">{formatDateTime(ses.started_at)}</td>
                  <td className="px-5 py-3">
                    <div className="flex items-center justify-end gap-2">
                      {/* A kubeconfig session has no screen to watch. The shells opened through it do. */}
                      {live && canReview && (ses.protocol === 'ssh' || (ses.protocol === 'kubernetes' && ses.has_recording)) && (
                        <button type="button" onClick={() => onWatchLive(ses.id)} className="btn btn-sm">
                          <Eye />
                          Watch
                        </button>
                      )}
                      {live && canEnd && (
                        <button type="button" onClick={() => void end(ses)} className="btn btn-sm btn-warn">
                          End session
                        </button>
                      )}
                      {playable && (
                        <button type="button" onClick={() => onOpenPlayback(ses.id)} className="btn btn-sm">
                          <Play />
                          Play recording
                        </button>
                      )}
                      {!live && !ses.has_recording && <span className="text-xs text-slate-500">Not recorded</span>}
                    </div>
                  </td>
                </tr>
              );
            })}
            {(list.failed || list.rows?.length === 0) && (
              <tr>
                <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-600">
                  {list.failed ? 'The sessions could not be loaded.' : filtering ? 'No sessions match.' : 'Sessions appear here when somebody connects to a target.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <ListEnd more={list.more} tooMany={list.tooMany} onMore={list.showMore} />
      </div>
    </div>
  );
}
