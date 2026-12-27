import { useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { api } from '../lib/api';
import { createLatestRequestTracker } from '../lib/asyncGuard';
import { formatDateTime } from '../lib/time';

interface Hit {
  key: string;
  sessionId: string;
  target: string;
  person: string;
  at: number;
  /** When it happened. */
  when: string;
  text: string;
  alert?: string;
  note?: string;
  playable: boolean;
}

interface Found {
  hits: Hit[];
  /** How to go on: a higher limit for commands, or the session to go on from for the screen. */
  next: { limit?: number; before?: string } | null;
  /** For the screen: the start of the oldest session that was searched, and what could not be read. */
  searchedTo?: string;
  unreadable: number;
}

/** Looks for a command, or for text on the screen, in every recorded session. */
export function SessionSearch({ onOpenPlayback }: { onOpenPlayback: (sessionId: string, seekSeconds?: number) => void }) {
  const [where, setWhere] = useState<'commands' | 'output'>('commands');
  const [text, setText] = useState('');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [found, setFound] = useState<Found | null>(null);
  const asked = useRef({ where, text, alertsOnly });
  const latest = useRef(createLatestRequestTracker());

  useEffect(() => {
    const tracker = latest.current;
    return () => tracker.invalidate();
  }, []);

  const search = async (more?: Found) => {
    if (!more) asked.current = { where, text: text.trim(), alertsOnly };
    const { where: place, text: q, alertsOnly: flagged } = asked.current; // the same search goes on, whatever the fields say now
    const token = latest.current.next();
    setBusy(true);
    setError('');
    try {
      let next: Found;
      if (place === 'output') {
        const res = await api.searchTranscripts({ q, before: more?.next?.before });
        const hits = res.results.map((r, i) => ({
          key: `${r.session_id}-${i}`,
          sessionId: r.session_id,
          target: r.target_name,
          person: r.user_email,
          at: r.elapsed_seconds,
          when: new Date(Date.parse(r.started_at) + r.elapsed_seconds * 1000).toISOString(),
          text: r.snippet,
          note: r.session_id !== res.results[i + 1]?.session_id && r.match_count > 5 ? `${r.match_count - 5} more in this session` : undefined,
          playable: true,
        }));
        next = {
          hits: [...(more?.hits ?? []), ...hits],
          next: res.next ? { before: res.next } : null,
          searchedTo: res.searched_to || more?.searchedTo,
          unreadable: (more?.unreadable ?? 0) + res.unreadable.length,
        };
      } else {
        const limit = more?.next?.limit ?? 100;
        const res = await api.searchCommands({ q, flagged, limit });
        next = {
          hits: res.results.map((r) => ({
            key: String(r.id),
            sessionId: r.session_id,
            target: r.target_name,
            person: r.user_email,
            at: r.elapsed_seconds,
            when: r.recorded_at,
            text: r.command,
            alert: r.flagged ? r.flag_reason || 'Raised an alert' : undefined,
            playable: r.has_recording,
          })),
          next: res.more ? { limit: Math.min(1000, limit * 3) } : null,
          unreadable: 0,
        };
        if (res.more && limit >= 1000) next.next = { limit };
      }
      if (latest.current.isLatest(token)) setFound(next);
    } catch (err) {
      if (latest.current.isLatest(token)) setError(err instanceof Error ? err.message : 'The search failed. Try again.');
    } finally {
      if (latest.current.isLatest(token)) setBusy(false);
    }
  };

  const hits = found?.hits ?? [];
  const atLimit = found?.next?.limit !== undefined && hits.length >= 1000;

  return (
    <div className="space-y-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void search();
        }}
        className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Where to look"
          value={where}
          onChange={(e) => {
            latest.current.invalidate();
            setBusy(false);
            setFound(null);
            setWhere(e.target.value as 'commands' | 'output');
          }}
          className="field"
        >
          <option value="commands">Commands</option>
          <option value="output">Screen output</option>
        </select>
        <input
          type="search"
          aria-label={where === 'output' ? 'Text on the screen' : 'Command'}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={where === 'output' ? 'For example, ERROR 1045' : 'For example, sudo or /etc/shadow'}
          className="field min-w-56 flex-1"
        />
        {where === 'commands' && (
          <label className="inline-flex h-9 cursor-pointer items-center gap-2 px-1 text-sm text-slate-700">
            <input type="checkbox" checked={alertsOnly} onChange={(e) => setAlertsOnly(e.target.checked)} />
            Alerts only
          </label>
        )}
        <button type="submit" disabled={busy || (where === 'output' && text.trim().length < 2)} className="btn btn-primary">
          <Search />
          {busy ? 'Searching...' : 'Search'}
        </button>
      </form>

      {error && (
        <p role="alert" className="text-sm text-rose-700">
          {error}
        </p>
      )}

      {hits.length > 0 && (
        <ul className="divide-y divide-slate-100 overflow-hidden rounded-xl border border-slate-200 bg-white">
          {hits.map((hit) => (
            <li key={hit.key}>
              <button
                type="button"
                disabled={!hit.playable}
                title={hit.playable ? 'Play the recording from here' : 'This session was not recorded'}
                onClick={() => onOpenPlayback(hit.sessionId, hit.at)}
                className="grid w-full gap-x-6 gap-y-1 px-5 py-3 text-left enabled:cursor-pointer enabled:hover:bg-slate-50 focus-visible:-outline-offset-2 md:grid-cols-[minmax(0,1fr)_14rem_10.5rem]"
              >
                <span className="min-w-0">
                  <span className="block break-all font-mono text-xs text-slate-900">{hit.text}</span>
                  {hit.alert && <span className="mt-0.5 block text-xs text-rose-700">{hit.alert}</span>}
                  {hit.note && <span className="mt-0.5 block text-xs text-slate-600">{hit.note}</span>}
                </span>
                <span className="min-w-0 text-xs text-slate-600">
                  <span className="block truncate font-medium text-slate-900">{hit.target}</span>
                  <span className="block truncate">{hit.person}</span>
                </span>
                <span className="text-xs text-slate-800 tabular-nums md:text-right">{formatDateTime(hit.when)}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {found && (
        <div role="status" className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm text-slate-700">
          <p>
            {hits.length === 0 && (found.searchedTo !== undefined ? 'Nothing on screen matched' : 'No commands matched.')}
            {found.searchedTo !== undefined && (found.next ? `${hits.length === 0 ? ' in' : 'Searched'} the recordings back to ${formatDateTime(found.searchedTo)}.` : `${hits.length === 0 ? ' in' : 'Searched'} all recordings.`)}
            {found.unreadable > 0 && ` ${found.unreadable === 1 ? '1 recording' : `${found.unreadable} recordings`} could not be read to the end.`}
            {atLimit && 'There are more than 1000 matches. Search for something more exact.'}
          </p>
          {found.next && !atLimit && (
            <button type="button" disabled={busy} onClick={() => void search(found)} className="btn btn-sm">
              {busy ? 'Searching...' : found.next.before ? 'Search older recordings' : 'Show more'}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
