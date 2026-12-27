import { useEffect, useRef, useState } from 'react';
import { Download, FileText, RefreshCw } from 'lucide-react';
import { Figure, Figures } from './Figures';
import { Menu } from './Menu';
import { Notice } from './Notice';
import { PageHeader } from './PageHeader';
import { Segments, Tabs } from './Tabs';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { createTimerRegistry } from '../lib/asyncGuard';
import {
  buildComplianceCLICommand,
  complianceQuery,
  countActionableControls,
  filterControls,
  sortChecks,
  splitByCoverage,
  CONTROL_STATUS_LABELS,
  FRAMEWORKS,
  type ControlFilterMode,
  type FrameworkChoice,
} from '../lib/compliance';
import type { CompliancePack, ControlAssessment, PostureReport } from '../types';

const STATUS_DOTS: Record<ControlAssessment['status'], string> = {
  met: 'bg-emerald-600',
  partial: 'bg-amber-500',
  attention: 'bg-rose-600',
  external: 'bg-slate-300',
};

/** One requirement or check: its state, what it is, and what to do about it. */
function Row({ dot, state, name, title, evidence, action }: { dot: string; state: string; name?: string; title: string; evidence?: string; action?: string }) {
  return (
    <li className="grid gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[9rem_minmax(0,1fr)]">
      <span className="flex items-center gap-2 self-start text-xs leading-[1.3125rem] text-slate-800">
        <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${dot}`} />
        {state}
      </span>
      <div className="min-w-0 max-w-4xl">
        <p className="whitespace-pre-line text-sm text-slate-900">{title}</p>
        {evidence && <p className="mt-0.5 text-xs text-slate-600">{evidence}</p>}
        {action && <p className="mt-0.5 text-xs text-amber-800">{action}</p>}
        {name && <p className="mt-0.5 text-xs text-slate-500">{name}</p>}
      </div>
    </li>
  );
}

function ControlRow({ control }: { control: ControlAssessment }) {
  return (
    <Row
      dot={STATUS_DOTS[control.status]}
      state={CONTROL_STATUS_LABELS[control.status]}
      name={[control.control_id, control.maturity_level, control.reference].filter(Boolean).join(', ')}
      title={control.title}
      evidence={control.evidence}
      action={control.recommendation}
    />
  );
}

export function ComplianceView() {
  const [period, setPeriod] = useUrlState<string>('days', '30', ['7', '30', '90']);
  const days = Number(period);
  const [framework, setFramework] = useUrlState<FrameworkChoice>('framework', '', FRAMEWORKS.map((f) => f.id));
  const query = complianceQuery(days, framework);
  const [view, setView] = useUrlState<'result' | 'requirements' | 'server'>('view', 'result', ['result', 'requirements', 'server']);
  const [pack, setPack] = useState<CompliancePack | null>(null);
  const [posture, setPosture] = useState<PostureReport | null>(null);
  const [postureBusy, setPostureBusy] = useState(false);
  const [postureError, setPostureError] = useState('');
  const [controlFilter, setControlFilter] = useUrlState<ControlFilterMode>('show', 'all', ['all', 'actionable', 'met']);
  const [copiedCLI, setCopiedCLI] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const timersRef = useRef(createTimerRegistry());

  useEffect(() => {
    const timers = timersRef.current;
    return () => timers.clearAll();
  }, []);

  const handleCopyCLICommand = async (shown: CompliancePack) => {
    try {
      await navigator.clipboard.writeText(buildComplianceCLICommand(days, shown.framework.id));
      setCopiedCLI(true);
      timersRef.current.schedule('copy-cli', () => setCopiedCLI(false), 2000);
    } catch {
      // ignore non-HTTPS clipboard restriction
    }
  };

  const loadPosture = async () => {
    setPostureBusy(true);
    setPostureError('');
    try {
      const res = await api.getCompliancePosture();
      setPosture(res.posture);
    } catch (err) {
      setPostureError(err instanceof Error ? err.message : 'The server could not be checked. Try again.');
    } finally {
      setPostureBusy(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    Promise.all([
      api.getCompliance(query),
      api.getCompliancePosture().catch(() => null),
    ])
      .then(([compRes, postRes]) => {
        if (cancelled) return;
        setPack(compRes);
        if (postRes?.posture) setPosture(postRes.posture);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : 'The result could not be loaded. Try again.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [query]);

  if (loading) {
    return <p className="text-sm text-slate-600">Checking the requirements...</p>;
  }

  if (error || !pack) {
    return (
      <Notice tone="bad">{error || 'The result could not be loaded. Try again.'}</Notice>
    );
  }

  const actionableCount = countActionableControls(pack);
  const covered = splitByCoverage(pack.requirements);
  const visible = filterControls(covered.assessed, controlFilter);
  const visibleRelated = filterControls(pack.related_controls, controlFilter);

  return (
    <div className="space-y-5">
      <PageHeader title="Compliance">
        <select aria-label="Framework" value={pack.framework.id} onChange={(e) => setFramework(e.target.value as FrameworkChoice)} className="field">
          {FRAMEWORKS.map((f) => (
            <option key={f.id} value={f.id}>
              {f.name}
            </option>
          ))}
        </select>
        <select aria-label="Period" value={days} onChange={(e) => setPeriod(e.target.value)} className="field">
          <option value={7}>Last 7 days</option>
          <option value={30}>Last 30 days</option>
          <option value={90}>Last 90 days</option>
        </select>
        <Menu
          label={copiedCLI ? 'Command copied' : 'Export'}
          icon={<Download />}
          entries={[
            { label: 'CSV', note: 'Each control, for a spreadsheet', href: `/api/v1/compliance/export?format=csv&${query}` },
            { label: 'JSON', note: 'Everything, for another tool', href: `/api/v1/compliance/export?format=json&${query}` },
            { label: 'Copy CLI command', note: 'To save the report from a script', onSelect: () => void handleCopyCLICommand(pack) },
          ]}
        />
        <a href={`/api/v1/compliance/export?format=html&${query}`} target="_blank" rel="noopener noreferrer" className="btn btn-primary">
          <FileText />
          Open report
        </a>
      </PageHeader>
      <Tabs
        label="Parts of this page"
        tabs={[
          { id: 'result', label: 'Result' },
          { id: 'requirements', label: 'Requirements' },
          { id: 'server', label: 'Server checks', count: posture ? posture.warnings + posture.failures : 0 },
        ]}
        value={view}
        onChange={setView}
      />

      {view === 'result' && <>
      <section aria-labelledby="result-heading" className="rounded-xl border border-slate-200 bg-white">
        <div className="grid gap-x-10 gap-y-4 px-5 py-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
          <div>
            <h2 id="result-heading" className="text-xs text-slate-600">
              {pack.framework.subject}
            </h2>
            <p className="mt-1.5 text-2xl font-medium tracking-[-0.02em] text-slate-900">
              {pack.result}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Only for the requirements that Sliprail can assess</p>
          </div>
          <div className="text-sm text-slate-700">
            <p>{pack.result_summary}</p>
            <p className="mt-1 text-xs text-slate-500">{pack.source}</p>
          </div>
        </div>
        <p role="note" className="rounded-b-xl border-t border-amber-200 bg-amber-50 px-5 py-3 text-xs text-amber-950">
          <strong className="font-medium">{pack.framework.notice_title}</strong> {pack.framework.notice}
        </p>
      </section>

      {pack.gaps && pack.gaps.length > 0 && (
        <section aria-labelledby="fix-heading" className="rounded-xl border border-slate-200 bg-white">
          <h2 id="fix-heading" className="section-title px-5 pt-4">
            What to fix
          </h2>
          <ul className="mt-2 divide-y divide-slate-100">
            {pack.gaps.map((gap) => {
              const [, text, controls] = /^([\s\S]*?)\s*(?:\((ISM-[^)]*)\))?$/.exec(gap) ?? ['', gap, ''];
              return (
                <li key={gap} className="flex items-start gap-3 px-5 py-2.5 text-sm">
                  <span aria-hidden="true" className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-amber-500" />
                  <span className="min-w-0 flex-1 text-slate-800">
                    {text.split(/(SLIPRAIL_[A-Z_]+(?:=\w+)?)/).map((part, i) => (i % 2 === 1 ? <code key={i} className="font-mono text-xs">{part}</code> : part))}
                  </span>
                  {controls && <span className="shrink-0 text-xs text-slate-500 max-sm:hidden">{controls}</span>}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <Figures>
        <Figure
          label="Targets that need approval"
          value={`${pack.summary.targets_requiring_approval} of ${pack.summary.total_targets}`}
          note={`${pack.summary.dual_approval_targets ?? 0} ${pack.summary.dual_approval_targets === 1 ? 'needs' : 'need'} two approvers`}
        />
        <Figure
          label="Targets with a stored credential"
          value={`${pack.summary.targets_with_vaulted_creds} of ${pack.summary.total_targets}`}
          note={`${pack.summary.local_vault_credentials} in Sliprail, ${pack.summary.keyring_credentials} in Keyring, ${pack.summary.azure_key_vault_credentials} in Key Vault`}
        />
        <Figure
          label="Recorded sessions"
          value={`${pack.summary.recorded_sessions} of ${pack.summary.sessions_in_window}`}
          note={`${pack.summary.verified_recordings} checked, ${pack.summary.flagged_commands ?? 0} commands raised an alert`}
        />
        <Figure
          label="Audit log"
          value={pack.audit_integrity.valid ? 'Intact' : 'Broken'}
          bad={!pack.audit_integrity.valid}
          note={`${pack.audit_integrity.total_events.toLocaleString('en-AU')} events checked`}
        />
      </Figures>

      <dl className="grid gap-x-8 rounded-xl border border-slate-200 bg-white px-5 py-1.5 text-sm md:grid-cols-2">
        {(
          [
            ['SSH certificates', pack.summary.ssh_ca_initialised ? `On, for ${pack.summary.targets_with_ssh_ca ?? 0} targets` : 'Off'],
            [
              'Credentials due for a change',
              `${pack.summary.stale_credentials ?? 0} of ${pack.summary.total_credentials} (limit: ${pack.summary.credential_max_age_days ?? 90} days)`,
            ],
            ['SSH targets with a pinned host key', `${pack.summary.ssh_targets_pinned ?? 0} of ${pack.summary.ssh_targets_total ?? 0}`],
            ['SIEM', pack.summary.siem_sink_configured ? (pack.summary.siem_sink_healthy ? 'Connected' : 'Failing') : 'Not connected'],
            ['Emergency use not reviewed yet', String(pack.summary.break_glass_unreviewed ?? 0)],
            ['Sessions end after', `${pack.summary.ssh_idle_timeout_minutes ?? 15} minutes without input`],
          ] as const
        ).map(([name, value]) => (
          <div key={name} className="flex items-baseline justify-between gap-6 border-b border-slate-100 py-2.5 last:border-b-0 md:[&:nth-last-child(2)]:border-b-0">
            <dt className="text-slate-600">{name}</dt>
            <dd className="text-right font-medium text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>
      </>}

      {view === 'requirements' && (
        <>
          <Segments
            label="Which requirements"
            tabs={[
              { id: 'all', label: 'All' },
              { id: 'actionable', label: 'Needs work', count: actionableCount },
              { id: 'met', label: 'Met' },
            ]}
            value={controlFilter}
            onChange={setControlFilter}
          />
          {visible.length > 0 && (
            <section aria-labelledby="requirements-heading" className="space-y-3">
              <h2 id="requirements-heading" className="section-title">
                {pack.framework.heading}
              </h2>
              <ul className="divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
                {visible.map((c) => (
                  <ControlRow key={c.control_id} control={c} />
                ))}
              </ul>
            </section>
          )}
          {controlFilter === 'all' && covered.external.length > 0 && (
            <details className="rounded-xl border border-slate-200 bg-white">
              <summary className="cursor-pointer px-5 py-3 text-sm font-medium text-slate-900 hover:bg-slate-50">
                {covered.external.length} more requirements need evidence from outside Sliprail
              </summary>
              <ul className="divide-y divide-slate-100 border-t border-slate-200">
                {covered.external.map((c) => (
                  <ControlRow key={c.control_id} control={c} />
                ))}
              </ul>
            </details>
          )}
          {visibleRelated.length > 0 && (
            <section aria-labelledby="related-heading" className="space-y-3">
              <h2 id="related-heading" className="section-title">
                {pack.framework.related_heading}
              </h2>
              <ul className="divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
                {visibleRelated.map((c) => (
                  <ControlRow key={c.control_id} control={c} />
                ))}
              </ul>
            </section>
          )}
          {visible.length + visibleRelated.length === 0 && <p className="text-sm text-slate-600">{controlFilter === 'actionable' ? 'Nothing needs work.' : 'No requirements are met yet.'}</p>}
        </>
      )}

      {view === 'server' && (
        <section aria-label="Server checks" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm text-slate-700">
              The settings of this server. <code className="font-mono text-xs">sliprail doctor</code> runs the same checks.
            </p>
            <button type="button" disabled={postureBusy} onClick={() => void loadPosture()} className="btn">
              <RefreshCw />
              {postureBusy ? 'Checking...' : 'Check again'}
            </button>
          </div>
          {postureError && <Notice tone="bad">{postureError}</Notice>}
          {posture && (
            <ul className="divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
              {sortChecks(posture.checks).map((chk) => (
                <Row
                  key={chk.id}
                  dot={{ pass: 'bg-emerald-600', warn: 'bg-amber-500', fail: 'bg-rose-600' }[chk.status]}
                  state={{ pass: 'Fine', warn: 'Needs a look', fail: 'Problem' }[chk.status]}
                  title={chk.summary}
                  action={chk.recommendation}
                />
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
