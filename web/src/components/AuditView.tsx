import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Download, ShieldCheck } from 'lucide-react';
import { Menu } from './Menu';
import { Dialog } from './Dialog';
import { ListEnd } from './ListEnd';
import { Notice, SearchField } from './Notice';
import { PageHeader } from './PageHeader';
import { Tabs } from './Tabs';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { createLatestRequestTracker, createTimerRegistry } from '../lib/asyncGuard';
import { formatDateTime } from '../lib/time';
import { buildAuditArchiveURL, buildAuditExportURL, validateArchiveDateRange } from '../lib/audit';
import type { AuditEvent, AuditHealthStatus, AuditVerification, Role, User, EmailStatus, WebhookStatus } from '../types';
import { roleNames, StatusBadge } from './Badges';

const PAGE = 200;
const MOST = 5000;

/** Only what somebody should look at stands out. */
const LOUD: Record<string, string> = { critical: 'Critical', high: 'High' };

export function AuditView({ user }: { user: User }) {
  const [view, setView] = useUrlState<'events' | 'delivery'>('view', 'events', ['events', 'delivery']);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [more, setMore] = useState(false);
  const [actionFilter, setActionFilter] = useUrlState<string>('action', '');
  const [actorFilter, setActorFilter] = useUrlState<string>('person', '');
  const [searchFilter, setSearchFilter] = useUrlState<string>('q', '');
  const [timeWindowHours, setTimeWindowHours] = useUrlState<string>('hours', '');
  const [outcomeFilter, setOutcomeFilter] = useUrlState<string>('outcome', '', ['success', 'denied', 'refused', 'failed']);
  const [severityFilter, setSeverityFilter] = useUrlState<string>('severity', '', ['critical', 'high', 'medium', 'low', 'info']);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [health, setHealth] = useState<AuditHealthStatus | null>(null);
  const [webhook, setWebhook] = useState<WebhookStatus | null>(null);
  const [email, setEmail] = useState<EmailStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [auditError, setAuditError] = useState('');
  const [showArchive, setShowArchive] = useState(false);
  const [archiveSince, setArchiveSince] = useState('');
  const [archiveUntil, setArchiveUntil] = useState('');
  const [copied, setCopied] = useState<number | null>(null);
  const eventsReqRef = useRef(createLatestRequestTracker());
  const healthReqRef = useRef(createLatestRequestTracker());
  const timersRef = useRef(createTimerRegistry());

  const copyDetails = async (ev: AuditEvent) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
      setCopied(ev.seq);
      timersRef.current.schedule('copy-event', () => setCopied(null), 2000);
    } catch {
      // The browser may refuse, and the text can still be selected.
    }
  };

  const computeSinceISO = (hoursStr: string): string | undefined => {
    const hrs = Number(hoursStr);
    if (!hrs || hrs <= 0) return undefined;
    return new Date(Date.now() - hrs * 3600 * 1000).toISOString();
  };

  const loadEvents = async (overrides?: {
    action?: string;
    actor?: string;
    q?: string;
    hours?: string;
    outcome?: string;
    severity?: string;
    limit?: number;
  }) => {
    const reqToken = eventsReqRef.current.next();
    setLoading(true);
    setAuditError('');
    try {
      const hoursVal = overrides?.hours ?? timeWindowHours;
      const res = await api.listAudit({
        action: overrides?.action ?? actionFilter,
        actor: overrides?.actor ?? actorFilter,
        q: overrides?.q ?? searchFilter,
        since: computeSinceISO(hoursVal),
        outcome: overrides?.outcome ?? outcomeFilter,
        severity: overrides?.severity ?? severityFilter,
        limit: overrides?.limit ?? PAGE,
      });
      if (!eventsReqRef.current.isLatest(reqToken)) return;
      setEvents(res.events);
      setMore(res.more);
    } catch (err) {
      if (!eventsReqRef.current.isLatest(reqToken)) return;
      setAuditError(err instanceof Error ? err.message : 'The events could not be loaded. Try again.');
    } finally {
      if (eventsReqRef.current.isLatest(reqToken)) {
        setLoading(false);
      }
    }
  };

  const loadHealth = async () => {
    const reqToken = healthReqRef.current.next();
    try {
      const [h, wh] = await Promise.all([
        api.getAuditHealth(),
        api.getNotificationStatus().catch(() => null),
      ]);
      if (!healthReqRef.current.isLatest(reqToken)) return;
      setHealth(h);
      if (wh?.webhook) setWebhook(wh.webhook);
      if (wh?.email) setEmail(wh.email);
    } catch {
      // ignore transient probe errors
    }
  };

  const sendTestAlert = async () => {
    const res = await api.sendTestWebhook();
    setWebhook(res.webhook);
    return 'The test alert was sent.';
  };

  useEffect(() => {
    const evTracker = eventsReqRef.current;
    const healthTracker = healthReqRef.current;
    const timers = timersRef.current;
    void loadEvents();
    void loadHealth();
    return () => {
      evTracker.invalidate();
      healthTracker.invalidate();
      timers.clearAll();
    };
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    setAuditError('');
    try {
      const res = await api.verifyAudit();
      setVerification(res.verification);
      void loadEvents();
      void loadHealth();
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Failed to verify audit hash chain');
    } finally {
      setVerifying(false);
    }
  };

  const buildExportHref = (format: 'jsonl' | 'cef' | 'csv') =>
    buildAuditExportURL(format, {
      action: actionFilter,
      actor: actorFilter,
      q: searchFilter,
      sinceISO: computeSinceISO(timeWindowHours),
      outcome: outcomeFilter,
      severity: severityFilter,
    });

  const archiveRangeErr = validateArchiveDateRange(archiveSince, archiveUntil);
  const archiveHref = buildAuditArchiveURL(archiveSince, archiveUntil);

  const canExport = user.role === 'admin' || user.role === 'auditor';

  return (
    <div className="space-y-4">
      <PageHeader title="Audit log">
        {canExport && (
          <Menu
            label="Export"
            icon={<Download />}
            entries={[
              { label: 'CSV', note: 'For a spreadsheet', href: buildExportHref('csv') },
              { label: 'JSONL', note: 'Every detail, one event on each line', href: buildExportHref('jsonl') },
              { label: 'CEF', note: 'For a SIEM', href: buildExportHref('cef') },
              { label: 'Archive', note: 'The whole log, with what is needed to check it offline', onSelect: () => setShowArchive(true) },
              { label: 'Checkpoint', note: 'Proof of what the log holds now. Keep it somewhere else.', href: '/api/v1/audit/checkpoint?download=1' },
            ]}
          />
        )}
        <button type="button" disabled={verifying} onClick={() => void handleVerify()} className="btn btn-primary">
          <ShieldCheck />
          {verifying ? 'Checking...' : 'Check for tampering'}
        </button>
      </PageHeader>
      <Tabs
        label="Parts of this page"
        tabs={[
          { id: 'events', label: 'Events' },
          { id: 'delivery', label: 'SIEM and alerts' },
        ]}
        value={view}
        onChange={setView}
      />

      {auditError && (
        <Notice tone="bad" onDismiss={() => setAuditError('')}>
          {auditError}
        </Notice>
      )}
      {verification ? (
        <Notice tone={verification.valid ? 'good' : 'bad'} onDismiss={() => setVerification(null)}>
          <span className="font-medium">
            {verification.valid
              ? `No tampering found in ${verification.total_events.toLocaleString('en-AU')} events.`
              : `Event ${verification.broken_at_seq} was changed or removed: ${verification.error}`}
          </span>{' '}
          {!verification.hmac_checked && 'The log is not signed, so set SLIPRAIL_AUDIT_HMAC_KEY for stronger proof.'}
          {verification.head_hash && <div className="mt-1 break-all font-mono text-xs opacity-80">Latest hash {verification.head_hash}</div>}
        </Notice>
      ) : (
        health && !health.chain_valid && <Notice tone="bad">Somebody changed or removed events in this log. Select Check for tampering to see where.</Notice>
      )}
      {view === 'events' && health?.sink.configured && !health.sink.healthy && <Notice tone="bad">Your SIEM is not getting events. {health.sink.required && 'New sessions stop until it does.'}</Notice>}

      {showArchive && (
        <Dialog title="Download an archive" onClose={() => setShowArchive(false)}>
          <p className="text-sm text-slate-700">The archive holds the whole log, so that anyone can check it offline. Choose dates to add a separate file with only those days.</p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="field-label">From (optional)</span>
              <input type="date" value={archiveSince} onChange={(e) => setArchiveSince(e.target.value)} className="field w-full" />
            </label>
            <label className="block">
              <span className="field-label">To (optional)</span>
              <input type="date" value={archiveUntil} onChange={(e) => setArchiveUntil(e.target.value)} className="field w-full" />
            </label>
          </div>
          {archiveRangeErr && (
            <p role="alert" className="mt-3 text-sm text-rose-700">
              {archiveRangeErr}
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button type="button" onClick={() => setShowArchive(false)} className="btn">
              Cancel
            </button>
            {!archiveRangeErr && (
              <a href={archiveHref} onClick={() => setShowArchive(false)} className="btn btn-primary">
                Download archive
              </a>
            )}
          </div>
        </Dialog>
      )}

      {view === 'delivery' && (
        <section aria-label="Where events go" className="divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
          {health && (
            <Delivery
              state={!health.sink.configured ? 'off' : health.sink.healthy ? 'ok' : 'failing'}
              title={health.sink.configured ? 'SIEM' : 'No SIEM is connected'}
              facts={
                health.sink.configured
                  ? `${health.sink.delivered_count} sent since the server started${health.sink.waiting_count ? `, ${health.sink.waiting_count} waiting` : ''}.${health.sink.dropped_count ? ` The SIEM has refused ${health.sink.dropped_count} so far. Search for audit.siem_refused to see which.` : ''}${health.sink.required ? ' Nobody can start a session while this fails.' : ''}`
                  : ''
              }
              problem={health.sink.last_error}
              setUp={<>Set <Setting>SLIPRAIL_AUDIT_SINK_URL</Setting> to send each event to your SIEM.</>}
            />
          )}
          {webhook && (
            <Delivery
              state={!webhook.configured ? 'off' : webhook.last_error ? 'failing' : 'ok'}
              title={webhook.configured ? `Alerts to ${webhook.format === 'json' ? 'a webhook' : webhook.format === 'teams' ? 'Teams' : 'Slack'}` : 'Alerts are not set up'}
              facts={
                webhook.configured
                  ? `${webhook.sent_count} sent, ${webhook.failed_count + webhook.dropped_count} failed${webhook.waiting_count ? `, ${webhook.waiting_count} waiting` : ''}${webhook.last_sent_at ? `, last at ${formatDateTime(webhook.last_sent_at)}` : ''}.${webhook.signed ? '' : ' They are not signed.'}${webhook.subscribed_events?.length ? ` Only for ${webhook.subscribed_events.join(', ')}.` : ''}`
                  : ''
              }
              setUp={<>Set <Setting>SLIPRAIL_WEBHOOK_URL</Setting> to send them to Teams, Slack, or your own webhook.</>}
              problem={webhook.last_error}
              test={user.role === 'admin' && webhook.configured ? sendTestAlert : undefined}
            />
          )}
          {email && (
            <Delivery
              state={!email.configured ? 'off' : email.last_error ? 'failing' : 'ok'}
              title={email.configured ? `Email to approvers, through ${email.relay}` : 'Email is not set up'}
              facts={email.configured ? `${email.sent_count} sent, ${email.failed_count} failed${email.waiting_count ? `, ${email.waiting_count} waiting` : ''}${email.last_sent_at ? `, last at ${formatDateTime(email.last_sent_at)}` : ''}.` : ''}
              setUp={<>Set <Setting>SLIPRAIL_SMTP_ADDR</Setting> and <Setting>SLIPRAIL_SMTP_FROM</Setting> to tell approvers about requests.</>}
              problem={email.last_error}
              test={user.role === 'admin' && email.configured ? async () => `Sent to ${(await api.sendTestEmail()).to}.` : undefined}
            />
          )}
        </section>
      )}
      {view === 'delivery' && webhook?.recent_deliveries && webhook.recent_deliveries.length > 0 && (
        <section aria-labelledby="recent-alerts" className="space-y-3 pt-2">
          <h2 id="recent-alerts" className="section-title">
            Recent alerts
          </h2>
          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
            <table className="stack-table w-full text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-5 py-3 text-left">Time</th>
                  <th className="px-5 py-3 text-left">Event</th>
                  <th className="px-5 py-3 text-left">Target</th>
                  <th className="px-5 py-3 text-left">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-800">
                {webhook.recent_deliveries.map((d, idx) => (
                  <tr key={`${d.timestamp}-${d.action}-${idx}`}>
                    <td className="whitespace-nowrap px-5 py-3">{formatDateTime(d.timestamp)}</td>
                    <td className="px-5 py-3 font-mono">{d.action}</td>
                    <td className="px-5 py-3">{d.target_name}</td>
                    <td className={`px-5 py-3 ${d.success ? '' : 'text-rose-700'}`}>
                      {d.success ? 'Sent' : d.error || `Failed with status ${d.status_code}`}
                      {d.attempts > 1 && `, after ${d.attempts} attempts`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {view === 'events' && <>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void loadEvents();
        }}
        className="flex flex-wrap items-center gap-2"
      >
        <SearchField label="Search events" value={searchFilter} onChange={setSearchFilter} placeholder="Search events" />
        <input aria-label="Action" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} placeholder="Action" className="field w-36" />
        <input aria-label="Person" value={actorFilter} onChange={(e) => setActorFilter(e.target.value)} placeholder="Person (email)" className="field w-36" />
        <select
          aria-label="Time"
          value={timeWindowHours}
          onChange={(e) => {
            const val = e.target.value;
            setTimeWindowHours(val);
            void loadEvents({ hours: val });
          }}
          className="field"
        >
          <option value="">Any time</option>
          <option value="1">Last hour</option>
          <option value="24">Last 24 hours</option>
          <option value="168">Last 7 days</option>
          <option value="720">Last 30 days</option>
        </select>
        <select
          aria-label="Severity"
          value={severityFilter}
          onChange={(e) => {
            const val = e.target.value;
            setSeverityFilter(val);
            void loadEvents({ severity: val });
          }}
          className="field"
        >
          <option value="">Any severity</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          aria-label="Outcome"
          value={outcomeFilter}
          onChange={(e) => {
            const val = e.target.value;
            setOutcomeFilter(val);
            void loadEvents({ outcome: val });
          }}
          className="field"
        >
          <option value="">Any outcome</option>
          <option value="success">Success</option>
          <option value="denied">Denied</option>
          <option value="refused">Refused</option>
          <option value="failed">Failed</option>
        </select>
        <button type="submit" className="btn">
          Search
        </button>
        {(searchFilter || actionFilter || actorFilter || timeWindowHours || severityFilter || outcomeFilter) && (
          <button
            type="button"
            onClick={() => {
              setSearchFilter('');
              setActionFilter('');
              setActorFilter('');
              setTimeWindowHours('');
              setSeverityFilter('');
              setOutcomeFilter('');
              void loadEvents({ q: '', action: '', actor: '', hours: '', severity: '', outcome: '' });
            }}
            className="btn"
          >
            Clear
          </button>
        )}
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-x-auto">
        <table className="stack-table in-order w-full text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
            <tr>
              <th className="relative w-10 py-2.5 pl-4">
                <span className="sr-only">Details</span>
              </th>
              <th className="text-left px-4 py-2.5">No.</th>
              <th className="text-left px-4 py-2.5">Time</th>
              <th className="text-left px-4 py-2.5">Action</th>
              <th className="text-left px-4 py-2.5">Outcome</th>
              <th className="text-left px-4 py-2.5">Person</th>
              <th className="text-left px-4 py-2.5">Target</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading && events.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  Loading...
                </td>
              </tr>
            ) : events.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  {auditError ? 'The events could not be loaded.' : 'No events match.'}
                </td>
              </tr>
            ) : (
              events.map((ev) => {
                const isExpanded = expandedSeq === ev.seq;
                return (
                  <Fragment key={ev.seq}>
                    <tr
                      onClick={() => setExpandedSeq(isExpanded ? null : ev.seq)}
                      className={`cursor-pointer hover:bg-slate-50 ${isExpanded ? 'bg-slate-50' : ''}`}
                    >
                      <td className="stack-hide py-2.5 pl-4">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`${isExpanded ? 'Collapse' : 'Expand'} details of event ${ev.seq}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedSeq(isExpanded ? null : ev.seq);
                          }}
                          className="p-0.5 rounded hover:bg-slate-200/70 text-slate-500 cursor-pointer"
                        >
                          {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        </button>
                      </td>
                      <td className="stack-hide px-4 py-2.5 text-slate-600 tabular-nums">{ev.seq}</td>
                      <td className="px-4 py-2.5 whitespace-nowrap text-slate-600">{formatDateTime(ev.timestamp)}</td>
                      <td className="px-4 py-2.5">
                        <span className="font-mono text-slate-900 wide:whitespace-nowrap">{ev.action}</span>
                        {LOUD[ev.severity] && (
                          <span className={`ml-2 inline-flex rounded-md border px-1.5 text-2xs font-medium leading-5 ${ev.severity === 'critical' ? 'border-rose-200 bg-rose-50 text-rose-800' : 'border-amber-200 bg-amber-50 text-amber-800'}`}>
                            {LOUD[ev.severity]}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">{ev.outcome === 'success' ? <span className="text-slate-700">Success</span> : <StatusBadge status={ev.outcome} />}</td>
                      <td className="px-4 py-2.5 text-slate-800">{ev.actor_email || 'Sliprail'}</td>
                      <td className="px-4 py-2.5 wide:w-full wide:min-w-44 wide:max-w-0">
                        {ev.target_name && <div className="truncate font-medium text-slate-800">{ev.target_name}</div>}
                        {ev.reason && <div className="text-slate-600 truncate">{ev.reason}</div>}
                        {ev.ticket_ref && <div className="font-mono text-2xs text-slate-600">{ev.ticket_ref}</div>}
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-slate-50">
                        <td colSpan={7} className="px-5 py-4 lg:pl-14">
                          <div className="grid gap-x-10 gap-y-5 lg:grid-cols-2">
                            <dl className="grid content-start gap-x-4 gap-y-1.5 sm:grid-cols-[7.5rem_minmax(0,1fr)]">
                              {(
                                [
                                  ['Reason', ev.reason],
                                  ['Role', ev.actor_role && (roleNames[ev.actor_role as Role] ?? ev.actor_role)],
                                  ['Address', ev.client_ip],
                                  ['Session', ev.session_id],
                                  ['Request', ev.grant_id],
                                  ['Event', ev.event_id],
                                  ['Hash', ev.event_hash],
                                  ['Previous hash', ev.prev_hash],
                                  ['Signature', ev.hmac_sig],
                                ] as [string, string | undefined][]
                              )
                                .filter(([, value]) => value)
                                .map(([name, value]) => (
                                  <Fragment key={name}>
                                    <dt className="text-slate-600">{name}</dt>
                                    <dd className={`min-w-0 break-all text-slate-900 ${name === 'Reason' || name === 'Role' ? '' : 'font-mono text-2xs leading-[1.1875rem]'}`}>{value}</dd>
                                  </Fragment>
                                ))}
                            </dl>
                            <div className="min-w-0">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-slate-600">Details</span>
                                <button type="button" onClick={() => void copyDetails(ev)} className="btn btn-sm">
                                  {copied === ev.seq ? <Check /> : <Copy />}
                                  {copied === ev.seq ? 'Copied' : 'Copy event'}
                                </button>
                              </div>
                              <pre className="mt-1 max-h-56 overflow-auto font-mono text-2xs text-slate-900">{JSON.stringify(ev.details ?? {}, null, 2)}</pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
        <ListEnd more={more && events.length < MOST} tooMany={more && events.length >= MOST} most={MOST} onMore={() => void loadEvents({ limit: Math.min(MOST, events.length * 2) })} />
      </div>
      </>}
    </div>
  );
}

function Setting({ children }: { children: string }) {
  return <code className="font-mono text-xs">{children}</code>;
}

interface DeliveryProps {
  state: 'ok' | 'failing' | 'off';
  title: string;
  facts: string;
  /** How to turn it on, shown only while it is off. */
  setUp: ReactNode;
  problem?: string;
  /** Sends a test, and says what happened. */
  test?: () => Promise<string>;
}

/** One place that events go to. */
function Delivery({ state, title, facts, setUp, problem, test }: DeliveryProps) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const run = async () => {
    if (!test) return;
    setBusy(true);
    setResult(null);
    try {
      setResult({ ok: true, text: await test() });
    } catch (err) {
      setResult({ ok: false, text: err instanceof Error ? err.message : 'The test was not sent.' });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex min-h-14 flex-wrap items-center justify-between gap-x-6 gap-y-2 px-5 py-3 text-sm">
      <div className="min-w-0">
        <p className="flex items-center gap-2.5 font-medium text-slate-900">
          <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${{ ok: 'bg-emerald-600', failing: 'bg-rose-600', off: 'bg-slate-300' }[state]}`} />
          {title}
        </p>
        <p className="pl-[1.125rem] text-slate-600">{state === 'off' ? setUp : facts}</p>
        {problem && <p className="pl-[1.125rem] text-rose-700">Last problem: {problem}</p>}
        {result && (
          <p role="status" className={`pl-[1.125rem] ${result.ok ? 'text-slate-900' : 'text-rose-700'}`}>
            {result.text}
          </p>
        )}
      </div>
      {test && (
        <button type="button" disabled={busy} onClick={() => void run()} className="btn">
          {busy ? 'Sending...' : 'Send a test'}
        </button>
      )}
    </div>
  );
}
