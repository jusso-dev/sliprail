import { useEffect, useRef, useState } from 'react';
import { Check, Copy, Plus, MoreHorizontal } from 'lucide-react';
import { Dialog } from './Dialog';
import { Segments } from './Tabs';
import { Menu } from './Menu';
import { Notice, SearchField } from './Notice';
import { PageHeader } from './PageHeader';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { createTimerRegistry } from '../lib/asyncGuard';
import { collectTargetTags, filterTargets } from '../lib/targets';
import { applyKubernetesSettings, readKubernetesSettings, type KubernetesSettings } from '../lib/kubernetes';
import { describeImportChange, hostKeyFile } from '../lib/targets-import';
import type { AccessRequest, CredentialMetadata, PAMSession, Protocol, Target, TargetImportChange, User } from '../types';
import { useActionDialog } from './ActionDialog';
import { KubernetesFields } from './KubernetesFields';
import { parseLocalDateTime, timeZone, timeZoneLabel, TIME_ZONES } from '../lib/time';
import { applyFileTransfer, FILE_TRANSFER_LABELS, readFileTransfer, type FileTransfer } from '../lib/fileTransfer';
import { describePrincipals } from '../lib/principals';
import { ProtocolBadge, TierBadge } from './Badges';

interface TargetsViewProps {
  user: User;
  targets: Target[];
  credentials: CredentialMetadata[];
  sessions: PAMSession[];
  ticketPattern?: string;
  /** Nobody can connect to a server whose host key is not saved. */
  strictHostKey: boolean;
  onRefresh: () => void;
  onRequestSubmitted: (request: AccessRequest) => void;
}

export function TargetsView({ user, targets, credentials, sessions, ticketPattern, strictHostKey, onRefresh, onRequestSubmitted }: TargetsViewProps) {
  const dialog = useActionDialog();
  const [protoFilter, setProtoFilter] = useUrlState<string>('type', 'all');
  const [tierFilter, setTierFilter] = useUrlState<string>('tier', 'all');
  const [envFilter, setEnvFilter] = useUrlState<string>('env', 'all');
  const [statusFilter, setStatusFilter] = useUrlState<'all' | 'enabled' | 'maintenance'>('status', 'all', ['all', 'enabled', 'maintenance']);
  const [tagFilter, setTagFilter] = useUrlState<string>('tag', '');
  const [searchQuery, setSearchQuery] = useUrlState<string>('q', '');
  const [requestTarget, setRequestTarget] = useState<Target | null>(null);
  const [breakGlassMode, setBreakGlassMode] = useState(false);
  const [duration, setDuration] = useState(15);
  const [reason, setReason] = useState('');
  const [ticketRef, setTicketRef] = useState('');
  const [startsAtLocal, setStartsAtLocal] = useState('');
  const [reqError, setReqError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [showModal, setShowModal] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editedVersion, setEditedVersion] = useState(''); // what the form was filled in from, so that a save cannot undo someone else's change
  const [newName, setNewName] = useState('');
  const [newProto, setNewProto] = useState<Protocol>('ssh');
  const [newHost, setNewHost] = useState('');
  const [newPort, setNewPort] = useState(22);
  const [newEnv, setNewEnv] = useState<'production' | 'staging' | 'development'>('production');
  const [newTier, setNewTier] = useState<0 | 1 | 2>(1);
  const [newNetPath, setNewNetPath] = useState<'direct' | 'blaktail'>('direct');
  const [newBTNode, setNewBTNode] = useState('');
  const [newHostKey, setNewHostKey] = useState('');
  const [newCredId, setNewCredId] = useState('');
  const [newUseSSHCA, setNewUseSSHCA] = useState(false);
  const [newSSHPrincipal, setNewSSHPrincipal] = useState('opsadmin');
  const [newAllowedDays, setNewAllowedDays] = useState('');
  const [newWinStart, setNewWinStart] = useState('');
  const [newWinEnd, setNewWinEnd] = useState('');
  const [newWinTZ, setNewWinTZ] = useState(timeZone());
  const [newAllowedCIDRs, setNewAllowedCIDRs] = useState('');
  const [newAllowedPrincipals, setNewAllowedPrincipals] = useState('');
  const [newApprovers, setNewApprovers] = useState('');
  const [newMaxDur, setNewMaxDur] = useState(30);
  const [newIdleTimeout, setNewIdleTimeout] = useState(0);
  const [newApprovalsReq, setNewApprovalsReq] = useState<1 | 2>(1);
  const [newAllowBG, setNewAllowBG] = useState(true);
  const [newReqTicket, setNewReqTicket] = useState(false);
  const [newExclusiveSession, setNewExclusiveSession] = useState(false);
  const [newTags, setNewTags] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newK8s, setNewK8s] = useState<KubernetesSettings>(readKubernetesSettings(undefined));
  const [newFileTransfer, setNewFileTransfer] = useState<FileTransfer>('off');
  const [togglingMaintId, setTogglingMaintId] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');
  const [actionNotice, setActionNotice] = useState('');
  const [keyless, setKeyless] = useState<Target | null>(null); // the target that was just added without a host key
  const [formError, setFormError] = useState('');
  const [probingHostKey, setProbingHostKey] = useState(false);
  const [probeInfo, setProbeInfo] = useState('');
  const [showImport, setShowImport] = useState(false);
  const [importJSON, setImportJSON] = useState('');
  const [importError, setImportError] = useState('');
  const [importPreview, setImportPreview] = useState<{ dry_run: boolean; created: string[]; updated: string[]; changes?: TargetImportChange[] } | null>(null);
  const [importBusy, setImportBusy] = useState(false);
  const [testingTargetId, setTestingTargetId] = useState<string | null>(null);
  const [copiedHostKeyId, setCopiedHostKeyId] = useState<string | null>(null);
  const timersRef = useRef(createTimerRegistry());

  useEffect(() => {
    const timers = timersRef.current;
    return () => timers.clearAll();
  }, []);
  const [testResult, setTestResult] = useState<{
    target_name: string;
    ok: boolean;
    latency_ms: number;
    summary: string;
    error?: string;
    host_key_fingerprint?: string;
  } | null>(null);
  const [fleetBusy, setFleetBusy] = useState(false);
  const [fleetReport, setFleetReport] = useState<{
    checked_at: string;
    checked: number;
    passed: number;
    failed: number;
    host_key_drift: number;
    skipped_disabled: number;
    not_checked: number;
    results: {
      target_id: string;
      target_name: string;
      hostname: string;
      port: number;
      ok: boolean;
      latency_ms: number;
      host_key_matched?: boolean;
      summary: string;
      error?: string;
    }[];
  } | null>(null);

  const allTags = collectTargetTags(targets);
  const filtered = filterTargets(targets, {
    query: searchQuery,
    protocol: protoFilter,
    environment: envFilter,
    tier: tierFilter,
    tag: tagFilter,
    status: statusFilter,
  });

  const copyHostKeySafe = async (targetId: string, fingerprint: string) => {
    try {
      await navigator.clipboard.writeText(fingerprint);
      setCopiedHostKeyId(targetId);
      timersRef.current.schedule(
        'copy-hostkey',
        () => setCopiedHostKeyId((prev) => (prev === targetId ? null : prev)),
        1500
      );
    } catch {
      setActionError('The browser did not allow copying.');
    }
  };

  const activeByTarget = new Map<string, PAMSession[]>();
  for (const s of sessions) {
    if (s.status === 'active') {
      const list = activeByTarget.get(s.target_id) ?? [];
      list.push(s);
      activeByTarget.set(s.target_id, list);
    }
  }

  const openRequestModal = (t: Target) => {
    setRequestTarget(t);
    setBreakGlassMode(false);
    setDuration(Math.min(15, t.max_duration_minutes));
    setReason('');
    setTicketRef('');
    setStartsAtLocal('');
    setReqError('');
  };

  const openCreateModal = () => {
    setEditingId(null);
    setNewName('');
    setNewProto('ssh');
    setNewHost('');
    setNewPort(22);
    setNewEnv('production');
    setNewTier(1);
    setNewNetPath('direct');
    setNewBTNode('');
    setNewHostKey('');
    setNewCredId('');
    setNewUseSSHCA(false);
    setNewSSHPrincipal('opsadmin');
    setNewAllowedDays('');
    setNewWinStart('');
    setNewWinEnd('');
    setNewWinTZ(timeZone());
    setNewAllowedCIDRs('');
    setNewAllowedPrincipals('');
    setNewApprovers('');
    setNewMaxDur(30);
    setNewIdleTimeout(0);
    setNewApprovalsReq(1);
    setNewAllowBG(true);
    setNewReqTicket(false);
    setNewExclusiveSession(false);
    setNewTags('');
    setNewDesc('');
    setNewK8s(readKubernetesSettings(undefined));
    setNewFileTransfer('off');
    setFormError('');
    setProbeInfo('');
    setShowModal(true);
  };

  const openEditModal = (t: Target) => {
    setEditingId(t.id);
    setNewName(t.name);
    setNewProto(t.protocol);
    setNewHost(t.hostname);
    setNewPort(t.port);
    setNewEnv(t.environment);
    setNewTier(t.eam_tier);
    setNewNetPath(t.network_path);
    setNewBTNode(t.blaktail_node ?? '');
    setNewHostKey(t.host_key_fingerprint ?? '');
    setNewCredId(t.credential_id ?? '');
    setNewUseSSHCA(Boolean(t.use_ssh_ca));
    setNewSSHPrincipal(t.ssh_cert_principal || 'opsadmin');
    setNewAllowedDays(t.allowed_days ?? '');
    setNewWinStart(t.window_start ?? '');
    setNewWinEnd(t.window_end ?? '');
    setNewWinTZ(t.window_timezone || 'Australia/Sydney');
    setNewAllowedCIDRs(t.allowed_cidrs ?? '');
    setNewAllowedPrincipals(t.allowed_principals ?? '');
    setNewApprovers(t.approvers ?? '');
    setNewMaxDur(t.max_duration_minutes);
    setNewIdleTimeout(t.idle_timeout_minutes ?? 0);
    setNewApprovalsReq(t.approvals_required === 2 ? 2 : 1);
    setNewAllowBG(t.allow_break_glass);
    setNewReqTicket(t.require_ticket);
    setNewExclusiveSession(Boolean(t.exclusive_session));
    setNewTags((t.tags ?? []).join(', '));
    setNewDesc(t.description ?? '');
    setNewK8s(readKubernetesSettings(t.metadata));
    setNewFileTransfer(readFileTransfer(t.metadata));
    setEditedVersion(t.updated_at);
    setFormError('');
    setProbeInfo('');
    setShowModal(true);
  };

  const readKeyOf = (t: Target) => {
    setKeyless(null);
    setActionNotice('');
    openEditModal(t);
    void handleProbeHostKey(t.id);
  };

  const handleProbeHostKey = async (id: string | null) => {
    if (!id) return;
    setFormError('');
    setProbeInfo('');
    setProbingHostKey(true);
    try {
      const res = await api.probeTargetHostKey(id);
      setNewHostKey(res.probe.fingerprint);
      setProbeInfo(
        `This is the key that ${res.probe.hostname}:${res.probe.port} shows now. Before you save it, compare it with the one on the server itself: ssh-keygen -lf ${hostKeyFile(res.probe.key_type)}`
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'The host key could not be read. Check the address, and try again.');
    } finally {
      setProbingHostKey(false);
    }
  };

  const handleRequestSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!requestTarget) return;
    setReqError('');
    setSubmitting(true);
    try {
      let submitted: { request: AccessRequest };
      if (breakGlassMode) {
        submitted = await api.invokeBreakGlass({
          target_id: requestTarget.id,
          duration_minutes: Math.min(15, duration),
          reason,
          ticket_ref: ticketRef,
        });
      } else {
        let startsAtISO: string | undefined;
        if (startsAtLocal.trim() !== '') {
          const parsed = parseLocalDateTime(startsAtLocal);
          if (Number.isNaN(parsed.getTime())) {
            setReqError('Invalid scheduled start date/time.');
            setSubmitting(false);
            return;
          }
          startsAtISO = parsed.toISOString();
        }
        submitted = await api.createRequest({
          target_id: requestTarget.id,
          duration_minutes: duration,
          reason,
          ticket_ref: ticketRef,
          starts_at: startsAtISO,
        });
      }
      setRequestTarget(null);
      onRefresh();
      onRequestSubmitted(submitted.request);
    } catch (err) {
      setReqError(err instanceof Error ? err.message : 'The request could not be sent. Try again.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    const metadata = targets.find((t) => t.id === editingId)?.metadata;
    const payload = {
      name: newName,
      protocol: newProto,
      hostname: newHost,
      port: Number(newPort),
      environment: newEnv,
      eam_tier: Number(newTier),
      network_path: newNetPath,
      blaktail_node: newBTNode,
      host_key_fingerprint: newHostKey,
      credential_id: newUseSSHCA ? '' : newCredId,
      use_ssh_ca: newProto === 'ssh' ? newUseSSHCA : false,
      ssh_cert_principal: newProto === 'ssh' && newUseSSHCA ? newSSHPrincipal : '',
      allowed_days: newAllowedDays,
      window_start: newWinStart,
      window_end: newWinEnd,
      window_timezone: newWinTZ,
      allowed_cidrs: newAllowedCIDRs,
      allowed_principals: newAllowedPrincipals,
      approvers: newApprovers,
      max_duration_minutes: Number(newMaxDur),
      idle_timeout_minutes: Number(newIdleTimeout) || 0,
      approvals_required: Number(newApprovalsReq),
      allow_break_glass: newAllowBG,
      require_ticket: newReqTicket,
      exclusive_session: newExclusiveSession,
      tags: newTags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      description: newDesc,
      ...(newProto === 'kubernetes'
        ? { metadata: applyKubernetesSettings(metadata, newK8s) }
        : {}),
      ...(newProto === 'ssh' ? { metadata: applyFileTransfer(metadata, newFileTransfer) } : {}),
    };
    try {
      let ended = 0;
      let added: Target | null = null;
      if (editingId) {
        ended = (await api.updateTarget(editingId, { ...payload, updated_at: editedVersion })).target.approvals_ended ?? 0;
      } else {
        added = (await api.createTarget(payload)).target;
      }
      setShowModal(false);
      const needsCredential = payload.protocol !== 'cloud_cli' && !payload.credential_id && !payload.use_ssh_ca;
      setKeyless(added?.protocol === 'ssh' && !added.host_key_fingerprint ? added : null);
      setActionNotice(
        `${newName} ${editingId ? 'saved' : 'added'}.${needsCredential ? ' Attach a credential before anyone can connect.' : ''}${
          ended ? ` It is now a different system or needs stricter approval, so ${ended === 1 ? '1 approval has' : `${ended} approvals have`} ended.` : ''
        }`,
      );
      onRefresh();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'The target could not be saved. Try again.');
    }
  };

  const handleTestConnection = async (t: Target) => {
    setTestingTargetId(t.id);
    setTestResult(null);
    try {
      const res = await api.testTargetConnection(t.id);
      setTestResult(res.result);
    } catch (err) {
      setTestResult({
        target_name: t.name,
        ok: false,
        latency_ms: 0,
        summary: 'Connectivity check failed',
        error: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setTestingTargetId(null);
    }
  };

  const handleFleetHealthCheck = async () => {
    setFleetBusy(true);
    setFleetReport(null);
    try {
      const res = await api.runTargetFleetHealthCheck();
      setFleetReport(res.report);
    } catch (err) {
      setTestResult({
        target_name: 'Check SSH and RDP targets',
        ok: false,
        latency_ms: 0,
        summary: 'Fleet health sweep failed',
        error: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setFleetBusy(false);
    }
  };

  const handleDelete = async (t: Target) => {
    const confirmed = await dialog.confirm({
      title: `Delete ${t.name}?`,
      description:
        'Open sessions end now, and nobody can use the target again. Past requests, sessions, and recordings are kept.',
      confirmLabel: 'Delete target',
      tone: 'danger',
    });
    if (!confirmed) return;
    setActionError('');
    try {
      await api.deleteTarget(t.id);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : `${t.name} could not be deleted. Try again.`);
    }
  };

  const handleToggleMaintenance = async (t: Target) => {
    const nextEnabled = !t.enabled;
    let reason = '';
    let killActive = false;
    if (!nextEnabled) {
      const live = activeByTarget.get(t.id)?.length ?? 0;
      const res = await dialog.openDialog({
        title: `Pause ${t.name}?`,
        description: 'Nobody can ask for access or start a session until you resume it. ',
        confirmLabel: 'Pause target',
        tone: 'warning',
        textField: {
          label: 'Reason',
          placeholder: 'Kernel patching, CHG-2026-0412',
          required: true,
          maxLength: 500,
        },
        checkbox:
          live > 0
            ? {
                label: live === 1 ? 'End the open session now' : `End the ${live} open sessions now`,
                defaultChecked: true,
              }
            : undefined,
      });
      if (res === null) return;
      reason = res.text;
      killActive = res.checked;
    } else {
      const ok = await dialog.confirm({
        title: `Resume ${t.name}?`,
        description: 'People can ask for access again.',
        confirmLabel: 'Resume target',
        tone: 'success',
      });
      if (!ok) return;
      reason = 'Maintenance complete';
    }
    setActionError('');
    setTogglingMaintId(t.id);
    try {
      await api.setTargetMaintenance(t.id, {
        enabled: nextEnabled,
        kill_active_sessions: killActive,
        reason,
      });
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : `${t.name} could not be changed. Try again.`);
    } finally {
      setTogglingMaintId(null);
    }
  };

  const handleRunImport = async (dryRun: boolean) => {
    setImportError('');
    setImportPreview(null);
    let parsedTargets: Record<string, unknown>[];
    try {
      const parsed = JSON.parse(importJSON) as unknown;
      if (Array.isArray(parsed)) {
        parsedTargets = parsed as Record<string, unknown>[];
      } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { targets?: unknown }).targets)) {
        parsedTargets = (parsed as { targets: Record<string, unknown>[] }).targets;
      } else {
        setImportError('Expected a JSON array of targets or an exported { "targets": [...] } bundle.');
        return;
      }
    } catch {
      setImportError('Invalid JSON syntax.');
      return;
    }
    setImportBusy(true);
    try {
      const res = await api.importTargets(parsedTargets, dryRun);
      setImportPreview(res.result);
      if (!dryRun) {
        onRefresh();
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'The targets could not be imported. Try again.');
    } finally {
      setImportBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader title="Targets">
        {(user.role === 'admin' || user.role === 'auditor') && (
          <Menu
            iconOnly
            label="More for targets"
            icon={<MoreHorizontal className="h-4 w-4" />}
            entries={[
              ...(user.role === 'admin'
                ? [
                    { label: fleetBusy ? 'Checking...' : 'Check SSH and RDP targets', note: 'Signs in over SSH, and looks at the certificates of desktops', disabled: fleetBusy, onSelect: () => void handleFleetHealthCheck() },
                    {
                      label: 'Import from JSON',
                      onSelect: () => {
                        setImportError('');
                        setImportPreview(null);
                        setShowImport(true);
                      },
                    },
                  ]
                : []),
              { label: 'Export as JSON', note: 'Without any secrets', href: '/api/v1/targets/export' },
            ]}
          />
        )}
        {user.role === 'admin' && (
          <button type="button" onClick={openCreateModal} className="btn btn-primary">
            <Plus />
            Add target
          </button>
        )}
      </PageHeader>

      {actionNotice && (
        <Notice tone="good" onDismiss={() => setActionNotice('')}>
          {actionNotice}
          {keyless && (
            <>
              {' '}
              {strictHostKey ? 'Nobody can connect until its host key is saved.' : 'Save its host key, so that no other server can pretend to be it.'}{' '}
              <button type="button" onClick={() => readKeyOf(keyless)} className="cursor-pointer font-medium text-teal-800 hover:underline">
                Read the host key
              </button>
            </>
          )}
        </Notice>
      )}
      {actionError && (
        <Notice tone="bad" onDismiss={() => setActionError('')}>
          {actionError}
        </Notice>
      )}
      {fleetReport && (
        <Notice tone={fleetReport.failed === 0 ? 'good' : 'bad'} onDismiss={() => setFleetReport(null)}>
          {fleetReport.checked === 0
            ? 'There are no active SSH or RDP targets to check.'
            : fleetReport.failed === 0
              ? `${fleetReport.checked === 1 ? 'The only target is' : `All ${fleetReport.checked} targets are`} ready.`
              : `${fleetReport.failed} of ${fleetReport.checked} targets ${fleetReport.failed === 1 ? 'has' : 'have'} a problem.`}
          {fleetReport.not_checked > 0 && ` Another ${fleetReport.not_checked} were not checked, because one run has a limit.`}
          {fleetReport.failed > 0 && (
            <ul className="mt-1.5 space-y-1 text-xs">
              {fleetReport.results
                .filter((r) => !r.ok)
                .map((r) => (
                  <li key={r.target_id}>
                    <strong className="font-medium">{r.target_name}</strong>: {r.summary}
                  </li>
                ))}
            </ul>
          )}
        </Notice>
      )}
      {testResult && (
        <Notice tone={testResult.ok ? 'good' : 'bad'} onDismiss={() => setTestResult(null)}>
          <strong className="font-medium">{testResult.target_name}</strong>: {testResult.summary}
          {testResult.host_key_fingerprint && <div className="mt-1 break-all font-mono text-xs">{testResult.host_key_fingerprint}</div>}
          {testResult.error && testResult.error !== testResult.summary && <div className="mt-1 break-words font-mono text-xs">{testResult.error}</div>}
        </Notice>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <SearchField label="Search targets" value={searchQuery} onChange={setSearchQuery} placeholder="Name, host, or description" />
        <select aria-label="Type" value={protoFilter} onChange={(e) => setProtoFilter(e.target.value)} className="field">
          <option value="all">Any type</option>
          <option value="ssh">SSH</option>
          <option value="rdp">RDP</option>
          <option value="kubernetes">Kubernetes</option>
          <option value="cloud_cli">Cloud CLI</option>
        </select>
        <select aria-label="Tier" value={tierFilter} onChange={(e) => setTierFilter(e.target.value)} className="field">
          <option value="all">Any tier</option>
          <option value="0">Tier 0</option>
          <option value="1">Tier 1</option>
          <option value="2">Tier 2</option>
        </select>
        <select aria-label="Environment" value={envFilter} onChange={(e) => setEnvFilter(e.target.value)} className="field">
          <option value="all">Any environment</option>
          <option value="production">Production</option>
          <option value="staging">Staging</option>
          <option value="development">Development</option>
        </select>
        {allTags.length > 0 && (
          <select aria-label="Tag" value={tagFilter} onChange={(e) => setTagFilter(e.target.value)} className="field max-w-44">
            <option value="">Any tag</option>
            {allTags.map((tag) => (
              <option key={tag} value={tag}>
                {tag}
              </option>
            ))}
          </select>
        )}
        {targets.some((t) => !t.enabled) && (
          <select aria-label="Status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as 'all' | 'enabled' | 'maintenance')} className="field">
            <option value="all">Any status</option>
            <option value="enabled">Active</option>
            <option value="maintenance">Paused</option>
          </select>
        )}
      </div>

      <div className="bg-white rounded-xl border border-slate-200 overflow-x-auto">
        <table className="stack-table w-full text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
            <tr>
              <th className="text-left px-5 py-3">Target</th>
              <th className="text-left px-5 py-3">Type</th>
              <th className="text-left px-5 py-3">Limits</th>
              <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.map((t) => {
              const liveSessions = activeByTarget.get(t.id) ?? [];
              return (
              <tr key={t.id}>
                <td className="px-5 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span title={t.description || undefined} className={`font-medium ${t.enabled ? 'text-slate-900' : 'text-slate-500 line-through'}`}>
                      {t.name}
                    </span>
                    {!t.enabled && (
                      <span className="rounded-md border border-amber-200 bg-amber-50 px-1.5 text-2xs font-medium leading-5 text-amber-800">Paused</span>
                    )}
                    {liveSessions.length > 0 && (
                      <span className="inline-flex items-center gap-1.5 text-xs text-slate-600" title={liveSessions.map((s) => s.user_email).join(', ')}>
                        <span aria-hidden="true" className={`h-2 w-2 rounded-full ${t.exclusive_session ? 'bg-amber-500' : 'bg-emerald-600'}`} />
                        {t.exclusive_session ? `In use by ${liveSessions[0].user_email}` : liveSessions.length === 1 ? '1 live session' : `${liveSessions.length} live sessions`}
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">
                    <span className="font-mono text-2xs text-slate-600">
                      {t.hostname}:{t.port}
                    </span>
                    , {t.environment}
                  </div>
                  {t.network_path === 'blaktail' && (
                    <div className="mt-0.5 text-xs text-slate-500">
                      Through BlakTail{t.blaktail_node && <>: <span className="font-mono text-2xs text-slate-600">{t.blaktail_node}</span></>}
                    </div>
                  )}
                  {t.use_ssh_ca && (
                    <div className="mt-0.5 text-xs text-slate-600">
                      Uses SSH certificates as <span className="font-mono">{t.ssh_cert_principal}</span>
                    </div>
                  )}
                  {t.protocol !== 'cloud_cli' && !t.credential_id && !t.use_ssh_ca && (
                    <div className="text-xs font-semibold text-amber-800 mt-0.5">No credential attached, so nobody can connect yet</div>
                  )}
                  {strictHostKey && t.protocol === 'ssh' && !t.host_key_fingerprint && (
                    <div className="mt-0.5 text-xs font-semibold text-amber-800">Host key not saved, so nobody can connect yet</div>
                  )}
                  {t.host_key_fingerprint && (
                    <div className="flex items-center gap-1.5 text-xs text-slate-500">
                      <span>Pinned key: {t.host_key_fingerprint.slice(0, 24)}...</span>
                      <button
                        type="button"
                        onClick={() => void copyHostKeySafe(t.id, t.host_key_fingerprint ?? '')}
                        aria-label={`Copy pinned SSH host key fingerprint for ${t.name}`}
                        title="Copy full SSH host key fingerprint"
                        className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-teal-50 hover:bg-teal-100 text-teal-800 text-2xs font-sans font-semibold cursor-pointer"
                      >
                        {copiedHostKeyId === t.id ? <Check className="w-2.5 h-2.5" /> : <Copy className="w-2.5 h-2.5" />}
                        {copiedHostKeyId === t.id ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  )}
                </td>
                <td className="px-5 py-3">
                  <div className="flex items-center gap-1.5 whitespace-nowrap">
                    <ProtocolBadge protocol={t.protocol} />
                    <TierBadge tier={t.eam_tier} />
                  </div>
                </td>
                <td className="px-5 py-3 text-xs text-slate-600">
                  <div className="min-w-44 text-slate-800">Up to {t.max_duration_minutes} minutes</div>
                  <div className="text-slate-500">
                    {[
                      t.require_approval ? (t.approvals_required === 2 ? 'Two approvers' : 'One approver') : 'No approval',
                      t.require_ticket && 'ticket',
                      t.exclusive_session && 'one person at a time',
                      t.idle_timeout_minutes && `ends after ${t.idle_timeout_minutes} idle minutes`,
                    ]
                      .filter(Boolean)
                      .join(', ')}
                  </div>
                  {t.protocol === 'ssh' && readFileTransfer(t.metadata) !== 'off' && (
                    <div className="text-slate-500">Files: {FILE_TRANSFER_LABELS[readFileTransfer(t.metadata)].toLowerCase()}</div>
                  )}
                  {(t.allowed_days || t.window_start) && (
                    <div className="text-xs text-slate-500">
                      {t.allowed_days || 'Every day'} {t.window_start ? `${t.window_start}-${t.window_end}` : ''} ({t.window_timezone || 'Australia/Sydney'})
                    </div>
                  )}
                  {t.allowed_cidrs && (
                    <div className="text-xs text-slate-500">
                      Only from {t.allowed_cidrs}
                    </div>
                  )}
                  {t.allowed_principals && (
                    <div className="text-xs text-slate-500">
                      Only for {describePrincipals(t.allowed_principals)}
                    </div>
                  )}
                  {t.require_approval && t.approvers && (
                    <div className="text-xs text-slate-500">
                      Approved by {describePrincipals(t.approvers)}
                    </div>
                  )}
                </td>
                <td className="px-5 py-3 text-right">
                  <div className="inline-flex items-center gap-0.5 whitespace-nowrap">
                    {t.can_request !== false && (
                      <button
                        type="button"
                        disabled={!t.enabled}
                        onClick={() => openRequestModal(t)}
                        title={t.enabled ? undefined : 'Nobody can use this target until it is resumed'}
                        className="btn btn-sm"
                      >
                        {t.enabled ? 'Request access' : 'Paused'}
                      </button>
                    )}
                    {user.role === 'admin' && (
                      <Menu
                        iconOnly
                        label={`More for ${t.name}`}
                        icon={<MoreHorizontal className="h-4 w-4" />}
                        entries={[
                          { label: 'Edit', onSelect: () => openEditModal(t) },
                          { label: testingTargetId === t.id ? 'Testing...' : 'Test the connection', disabled: testingTargetId === t.id, onSelect: () => void handleTestConnection(t) },
                          {
                            label: t.enabled ? 'Pause' : 'Resume',
                            note: t.enabled ? 'Nobody can connect until you resume it' : undefined,
                            disabled: togglingMaintId === t.id,
                            onSelect: () => void handleToggleMaintenance(t),
                          },
                          { label: 'Delete', danger: true, onSelect: () => void handleDelete(t) },
                        ]}
                      />
                    )}
                  </div>
                </td>
              </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={4} className="px-5 py-8 text-center text-slate-500 text-sm">
                  {targets.length === 0 ? 'No targets yet. An administrator adds the servers and clusters that people can ask to use.' : 'No targets match.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {requestTarget && (
        <Dialog title={`${breakGlassMode ? 'Emergency access' : 'Request access'} to ${requestTarget.name}`} onClose={() => setRequestTarget(null)}>
            {requestTarget.allow_break_glass && (
              <Segments
                label="Kind of access"
                tabs={[
                  { id: 'ask', label: 'Ask for approval' },
                  { id: 'emergency', label: 'Emergency' },
                ]}
                value={breakGlassMode ? 'emergency' : 'ask'}
                onChange={(kind) => {
                  setBreakGlassMode(kind === 'emergency');
                  if (kind === 'emergency') setDuration(Math.min(15, requestTarget.max_duration_minutes));
                }}
              />
            )}
            <p className={`text-sm text-slate-700 ${requestTarget.allow_break_glass ? 'mt-4' : ''}`}>
              {breakGlassMode
                ? 'You get access at once, for up to 15 minutes. It raises a critical alert, and someone else must review it afterwards.'
                : !requestTarget.require_approval
                  ? 'You get access at once.'
                  : requestTarget.approvals_required === 2
                    ? 'Two approvers must agree before you can connect.'
                    : 'An approver must agree before you can connect.'}
              {!breakGlassMode && requestTarget.require_approval && requestTarget.approvers && ` Ask ${describePrincipals(requestTarget.approvers)}.`}
            </p>
            <form onSubmit={handleRequestSubmit} className="mt-4 space-y-4">
              <div>
                <label htmlFor="target-field-1" className="field-label">
                  Minutes (up to {breakGlassMode ? Math.min(15, requestTarget.max_duration_minutes) : requestTarget.max_duration_minutes})
                </label>
                <input id="target-field-1"
                  type="number"
                  min={1}
                  max={breakGlassMode ? Math.min(15, requestTarget.max_duration_minutes) : requestTarget.max_duration_minutes}
                  value={duration}
                  onChange={(e) => setDuration(Number(e.target.value))}
                  required
                  className="field w-full"
                />
              </div>
              {!breakGlassMode && (
                <div>
                  <label htmlFor="target-field-2" className="field-label">
                    Start, in {timeZoneLabel()} (optional, up to 7 days ahead)
                  </label>
                  <input id="target-field-2"
                    type="datetime-local"
                    value={startsAtLocal}
                    onChange={(e) => setStartsAtLocal(e.target.value)}
                    className="field w-full font-mono text-xs"
                  />
                </div>
              )}
              <div>
                <label htmlFor="target-field-3" className="field-label">
                  {breakGlassMode ? 'Incident number' : requestTarget.require_ticket ? 'Ticket number' : 'Ticket number (optional)'}
                </label>
                <input id="target-field-3"
                  type="text"
                  required={breakGlassMode || requestTarget.require_ticket}
                  value={ticketRef}
                  onChange={(e) => setTicketRef(e.target.value)}
                  placeholder={breakGlassMode ? 'INC-2026-1029' : 'CHG-2026-0412'}
                  className="field w-full"
                />
                {ticketPattern && (
                  <p className="mt-1 text-xs text-slate-600">
                    Must match <code className="font-mono text-2xs">{ticketPattern}</code>
                  </p>
                )}
              </div>
              <div>
                <label htmlFor="request-reason" className="field-label">
                  {breakGlassMode ? 'What is the emergency?' : 'Why do you need access?'}
                </label>
                <textarea
                  id="request-reason"
                  required
                  minLength={breakGlassMode ? 12 : 5}
                  rows={3}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="What you will do and why. The approver sees this."
                  className="field h-auto py-2 w-full"
                />
              </div>
              {reqError && (
                <p role="alert" className="text-sm text-rose-700">
                  {reqError}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setRequestTarget(null)} className="btn">
                  Cancel
                </button>
                <button type="submit" disabled={submitting} className={breakGlassMode ? 'btn btn-danger' : 'btn btn-primary'}>
                  {submitting ? 'Sending...' : breakGlassMode ? 'Get emergency access' : 'Request access'}
                </button>
              </div>
            </form>
        </Dialog>
      )}

      {showImport && (
        <Dialog wide title="Import targets" onClose={() => setShowImport(false)}>
          <label className="block">
            <span className="field-label">Targets as JSON, as in an export</span>
            <textarea
              rows={10}
              spellCheck={false}
              value={importJSON}
              onChange={(e) => {
                setImportJSON(e.target.value);
                setImportPreview(null);
              }}
              placeholder='{"targets": [{"name": "mel-prod-app-01", "protocol": "ssh", "hostname": "10.30.1.10", "port": 22, "eam_tier": 1}]}'
              className="field h-auto w-full py-2 font-mono text-xs"
            />
          </label>
          <p className="mt-1.5 text-xs text-slate-600">A target with a name that exists is changed. If one has a mistake, none are imported.</p>
          {importPreview && (
            <p role="status" className="mt-3 text-sm text-slate-900">
              {importPreview.dry_run
                ? `This would add ${importPreview.created.length} and change ${importPreview.updated.length}`
                : `Added ${importPreview.created.length} and changed ${importPreview.updated.length}`}
              {importPreview.created.length + importPreview.updated.length > 0 ? `: ${[...importPreview.created, ...importPreview.updated].join(', ')}` : ''}.
              {importPreview.dry_run && ' Nothing has changed yet.'}
            </p>
          )}
          {importPreview && importPreview.updated.length > 0 && (
            <ul className="mt-2 max-h-60 space-y-2 overflow-y-auto text-xs text-slate-700">
              {importPreview.updated.length > (importPreview.changes?.length ?? 0) && (
                <li>{importPreview.updated.length - (importPreview.changes?.length ?? 0)} of them are the same as before.</li>
              )}
              {(importPreview.changes ?? []).map((c) => (
                <li key={c.name}>
                  <span className="font-medium text-slate-900">{c.name}</span>
                  {c.approvals_ended > 0 && (
                    <span className="font-medium text-amber-800">
                      {' '}
                      {importPreview.dry_run ? 'would end' : 'ended'} {c.approvals_ended === 1 ? '1 approval' : `${c.approvals_ended} approvals`}
                    </span>
                  )}
                  <ul className="mt-0.5 space-y-0.5 break-words">
                    {describeImportChange(c, credentials).map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          )}
          {importError && (
            <p role="alert" className="mt-3 text-sm text-rose-700">
              {importError}
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button type="button" disabled={importBusy || !importJSON.trim()} onClick={() => void handleRunImport(true)} className="btn">
              Preview
            </button>
            <button type="button" disabled={importBusy || !importJSON.trim()} onClick={() => void handleRunImport(false)} className="btn btn-primary">
              Import targets
            </button>
          </div>
        </Dialog>
      )}

      {showModal && (
        <Dialog wide title={editingId ? `Edit ${newName}` : 'Add a target'} onClose={() => setShowModal(false)}>
            <form onSubmit={handleSaveTarget} className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="target-field-4" className="field-label">Name</label>
                <input id="target-field-4" required value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="syd-db-01" className="field w-full" />
              </div>
              <div>
                <label htmlFor="target-field-5" className="field-label">Type</label>
                <select id="target-field-5"
                  value={newProto}
                  onChange={(e) => {
                    const p = e.target.value as Protocol;
                    setNewProto(p);
                    if (!editingId) {
                      setNewPort(p === 'ssh' ? 22 : p === 'rdp' ? 3389 : p === 'kubernetes' ? 6443 : 443);
                    }
                  }}
                  className="field w-full"
                >
                  <option value="ssh">SSH</option>
                  <option value="rdp">RDP</option>
                  <option value="kubernetes">Kubernetes</option>
                  <option value="cloud_cli">Cloud CLI</option>
                </select>
              </div>
              <div>
                <label htmlFor="target-field-6" className="field-label">Hostname or IP address</label>
                <input id="target-field-6" required value={newHost} onChange={(e) => setNewHost(e.target.value)} placeholder="10.20.1.15" className="field w-full" />
              </div>
              <div>
                <label htmlFor="target-field-7" className="field-label">Port</label>
                <input id="target-field-7" type="number" required value={newPort} onChange={(e) => setNewPort(Number(e.target.value))} className="field w-full" />
              </div>
              <div>
                <label htmlFor="target-field-8" className="field-label">Environment</label>
                <select id="target-field-8" value={newEnv} onChange={(e) => setNewEnv(e.target.value as 'production' | 'staging' | 'development')} className="field w-full">
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="development">Development</option>
                </select>
              </div>
              <div>
                <label htmlFor="target-field-9" className="field-label">Risk tier</label>
                <select id="target-field-9" value={newTier} onChange={(e) => setNewTier(Number(e.target.value) as 0 | 1 | 2)} className="field w-full">
                  <option value={0}>Tier 0, such as a domain controller</option>
                  <option value={1}>Tier 1, such as a server</option>
                  <option value={2}>Tier 2, such as a workstation</option>
                </select>
              </div>
              {newProto === 'ssh' && (
                <div className="sm:col-span-2">
                  <div className="flex items-center justify-between mb-1">
                    <label htmlFor="target-host-key" className="block text-xs font-semibold text-slate-700">
                      Host key fingerprint{strictHostKey ? '' : ' (optional)'}
                    </label>
                    {editingId && (
                      <button
                        type="button"
                        disabled={probingHostKey}
                        onClick={() => void handleProbeHostKey(editingId)}
                        className="btn btn-sm"
                      >
                        {probingHostKey ? 'Reading...' : 'Read it from the host'}
                      </button>
                    )}
                  </div>
                  <input id="target-host-key" value={newHostKey} onChange={(e) => setNewHostKey(e.target.value)} placeholder="SHA256:..." className="field w-full font-mono text-xs" />
                  {!editingId && !newHostKey && (
                    <p className="mt-1 text-xs text-slate-500">If you do not have it, leave this empty. You can read it from the host once the target is added.</p>
                  )}
                  {probeInfo && (
                    <div role="status" className="mt-1.5 text-xs text-slate-700">
                      {probeInfo}
                    </div>
                  )}
                </div>
              )}
              {newProto === 'ssh' && (
                <div className="sm:col-span-2 space-y-3">
                  <div className="flex items-center gap-2">
                    <input
                      id="use-ssh-ca-chk"
                      type="checkbox"
                      checked={newUseSSHCA}
                      onChange={(e) => setNewUseSSHCA(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <label htmlFor="use-ssh-ca-chk" className="text-sm text-slate-800">
                      Use SSH certificates, with no stored password or key
                    </label>
                  </div>
                  {newUseSSHCA && (
                    <div>
                      <label htmlFor="target-field-14" className="field-label">
                        Username on the host
                      </label>
                      <input id="target-field-14"
                        required
                        value={newSSHPrincipal}
                        onChange={(e) => setNewSSHPrincipal(e.target.value)}
                        placeholder="opsadmin"
                        className="field w-full font-mono text-xs"
                      />
                    </div>
                  )}
                </div>
              )}
              {newProto === 'kubernetes' && <KubernetesFields value={newK8s} onChange={setNewK8s} />}
              {(!newUseSSHCA || newProto !== 'ssh') && (
                <div className="sm:col-span-2">
                  <label htmlFor="target-field-15" className="field-label">Credential</label>
                  <select id="target-field-15" value={newCredId} onChange={(e) => setNewCredId(e.target.value)} className="field w-full">
                    <option value="">None (attach later)</option>
                    {credentials.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div>
                <label htmlFor="target-field-16" className="field-label">Approvals needed</label>
                <select id="target-field-16"
                  value={newApprovalsReq}
                  onChange={(e) => setNewApprovalsReq(Number(e.target.value) as 1 | 2)}
                  className="field w-full"
                >
                  <option value={1}>One</option>
                  <option value={2}>Two different people</option>
                </select>
              </div>
              <div className="sm:col-span-2 flex items-center gap-2">
                <input
                  id="require-ticket-chk"
                  type="checkbox"
                  checked={newReqTicket}
                  onChange={(e) => setNewReqTicket(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <label htmlFor="require-ticket-chk" className="text-sm text-slate-800">
                  People must give a ticket number
                </label>
              </div>
              <details
                open={Boolean(editingId)}
                onInvalidCapture={(e) => {
                  e.currentTarget.open = true; // the browser cannot point at a field inside a closed section
                }}
                className="sm:col-span-2 rounded-lg border border-slate-200"
              >
                <summary className="px-3 py-2.5 text-sm font-semibold text-slate-900 cursor-pointer">
                  Advanced settings
                </summary>
                <div className="grid gap-4 border-t border-slate-200 p-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="target-field-10" className="field-label">Network path</label>
                    <select id="target-field-10" value={newNetPath} onChange={(e) => setNewNetPath(e.target.value as 'direct' | 'blaktail')} className="field w-full">
                      <option value="direct">Direct</option>
                      <option value="blaktail">BlakTail private network</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="target-field-11" className="field-label">Longest access (minutes)</label>
                    <input id="target-field-11" type="number" min={1} max={480} value={newMaxDur} onChange={(e) => setNewMaxDur(Number(e.target.value))} className="field w-full" />
                  </div>
                  {newProto === 'ssh' && (
                    <div>
                      <label htmlFor="target-field-12" className="field-label">
                        End after this many idle minutes (0 uses the server's limit)
                      </label>
                      <input id="target-field-12"
                        type="number"
                        min={0}
                        max={60}
                        value={newIdleTimeout}
                        onChange={(e) => setNewIdleTimeout(Number(e.target.value))}
                        className="field w-full"
                      />
                    </div>
                  )}
                  {newProto === 'ssh' && (
                    <div className="sm:col-span-2">
                      <label htmlFor="target-file-transfer" className="field-label">Copying files with sftp or scp</label>
                      <select id="target-file-transfer"
                        aria-describedby="target-file-transfer-help"
                        value={newFileTransfer}
                        onChange={(e) => setNewFileTransfer(e.target.value as FileTransfer)}
                        className="field w-full"
                      >
                        {Object.entries(FILE_TRANSFER_LABELS).map(([value, label]) => (
                          <option key={value} value={value}>{label}</option>
                        ))}
                      </select>
                      <p id="target-file-transfer-help" className="mt-1 text-xs text-slate-500">
                        Works over native SSH only. Sliprail logs each file&apos;s path, size and SHA-256, and does not keep a copy. Uploading also allows
                        renaming and deleting files.
                      </p>
                    </div>
                  )}
                  {newNetPath === 'blaktail' && (
                    <div className="sm:col-span-2">
                      <label htmlFor="target-field-13" className="field-label">BlakTail node name</label>
                      <input id="target-field-13" value={newBTNode} onChange={(e) => setNewBTNode(e.target.value)} placeholder="node-syd-01.acme.blaktail" className="field w-full" />
                    </div>
                  )}
                  <div className="flex items-center gap-2 sm:col-span-2">
                    <input
                      id="allow-bg-chk"
                      type="checkbox"
                      checked={newAllowBG}
                      onChange={(e) => setNewAllowBG(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <label htmlFor="allow-bg-chk" className="text-sm text-slate-800">
                      Allow emergency access without approval, for up to 15 minutes
                    </label>
                  </div>
                  <div className="sm:col-span-2 flex items-center gap-2">
                    <input
                      id="exclusive-session-chk"
                      type="checkbox"
                      checked={newExclusiveSession}
                      onChange={(e) => setNewExclusiveSession(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <label htmlFor="exclusive-session-chk" className="text-sm text-slate-800">
                      Only one person can be connected at a time
                    </label>
                  </div>
                  <div className="sm:col-span-2">
                    <div className="field-label">
                      Allowed times (optional). Emergency access ignores them.
                    </div>
                    <div className="grid sm:grid-cols-[minmax(0,5fr)_minmax(0,2fr)_minmax(0,2fr)_minmax(0,5fr)] gap-2">
                      <div>
                        <label htmlFor="target-field-17" className="mb-1 block text-xs text-slate-600">Days</label>
                        <select id="target-field-17"
                          value={newAllowedDays}
                          onChange={(e) => setNewAllowedDays(e.target.value)}
                          className="field w-full"
                        >
                          <option value="">Any day</option>
                          <option value="Mon,Tue,Wed,Thu,Fri">Weekdays</option>
                          <option value="Sat,Sun">Weekends</option>
                          <option value="Tue,Thu">Patch days (Tue, Thu)</option>
                        </select>
                      </div>
                      <div>
                        <label htmlFor="target-field-18" className="mb-1 block text-xs text-slate-600">From</label>
                        <input id="target-field-18"
                          value={newWinStart}
                          onChange={(e) => setNewWinStart(e.target.value)}
                          placeholder="08:00"
                          className="field w-full"
                        />
                      </div>
                      <div>
                        <label htmlFor="target-field-19" className="mb-1 block text-xs text-slate-600">Until</label>
                        <input id="target-field-19"
                          value={newWinEnd}
                          onChange={(e) => setNewWinEnd(e.target.value)}
                          placeholder="18:00"
                          className="field w-full"
                        />
                      </div>
                      <div>
                        <label htmlFor="target-field-20" className="mb-1 block text-xs text-slate-600">Time zone</label>
                        <select id="target-field-20"
                          value={newWinTZ}
                          onChange={(e) => setNewWinTZ(e.target.value)}
                          className="field w-full"
                        >
                          {[...new Set([newWinTZ, timeZone(), ...TIME_ZONES])].map((name) => (
                            <option key={name} value={name}>{name}</option>
                          ))}
                        </select>
                      </div>
                    </div>
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="target-field-21" className="field-label">
                      Allowed networks (optional, separated by commas)
                    </label>
                    <input id="target-field-21"
                      value={newAllowedCIDRs}
                      onChange={(e) => setNewAllowedCIDRs(e.target.value)}
                      placeholder="10.0.0.0/8, 100.64.0.0/10"
                      className="field w-full font-mono text-xs"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="target-field-22" className="field-label">
                      Who can ask for access (optional, separated by commas)
                    </label>
                    <input id="target-field-22"
                      value={newAllowedPrincipals}
                      onChange={(e) => setNewAllowedPrincipals(e.target.value)}
                      placeholder="sam@example.com.au, *@sre.example.com.au, group:Linux Admins"
                      className="field w-full font-mono text-xs"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="target-field-25" className="field-label">
                      Who can approve (optional, separated by commas)
                    </label>
                    <input id="target-field-25"
                      value={newApprovers}
                      onChange={(e) => setNewApprovers(e.target.value)}
                      placeholder="lead@example.com.au, group:Database Owners"
                      aria-describedby="target-field-25-note"
                      className="field w-full font-mono text-xs"
                    />
                    <p id="target-field-25-note" className="mt-1 text-xs text-slate-600">
                      They also need the approver or administrator role. Groups come from your identity provider.
                    </p>
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="target-field-23" className="field-label">
                      Tags (optional, separated by commas)
                    </label>
                    <input id="target-field-23"
                      value={newTags}
                      onChange={(e) => setNewTags(e.target.value)}
                      placeholder="sydney, core, database"
                      className="field w-full font-mono text-xs"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="target-field-24" className="field-label">Description</label>
                    <input id="target-field-24" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} className="field w-full" />
                  </div>
                </div>
              </details>
              {formError && (
                <p role="alert" className="text-sm text-rose-700 sm:col-span-2">
                  {formError}
                </p>
              )}
              <div className="flex justify-end gap-2 sm:col-span-2">
                <button type="button" onClick={() => setShowModal(false)} className="btn">
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  {editingId ? 'Save changes' : 'Add target'}
                </button>
              </div>
            </form>
        </Dialog>
      )}
    </div>
  );
}
