import { Fragment, useEffect, useRef, useState } from 'react';
import { Check, Copy, Download, Monitor, Terminal, Ticket } from 'lucide-react';
import { Dialog } from './Dialog';
import { ListEnd } from './ListEnd';
import { Notice, SearchField } from './Notice';
import { PageHeader } from './PageHeader';
import { useUrlState } from '../lib/address';
import { useServerList } from '../lib/useServerList';
import { api } from '../lib/api';
import { createTimerRegistry } from '../lib/asyncGuard';
import { formatRemaining } from '../lib/asciicast';
import { formatDateTime } from '../lib/time';
import { downloadText } from '../lib/download';
import {
  isOverduePendingRequest,
  isScheduledFutureRequest,
  requestsToDecide,
  sortRequestsForAction,
} from '../lib/requests';
import { describePrincipals } from '../lib/principals';
import type { AccessRequest, CLITicket, RDPLaunchTicket, SSHBastionTicket, Target, User } from '../types';
import { FILE_TRANSFER_LABELS, readFileTransfer } from '../lib/fileTransfer';
import { useActionDialog } from './ActionDialog';
import { ProtocolBadge, StatusBadge, TierBadge } from './Badges';

interface RequestsViewProps {
  user: User;
  allowSelfApproval: boolean;
  rdpGuacdEnabled: boolean;
  rdpTicketEnabled: boolean;
  sshBastionEnabled: boolean;
  /** Changes when the console refreshes. */
  refreshed: number;
  targets: Target[];
  /** Shown once on arrival, for example after submitting a request. */
  initialNotice?: string;
  onRefresh: () => void;
  onOpenSSH: (req: AccessRequest) => void;
  onOpenRDP: (req: AccessRequest) => void;
}

/** The facts an approver needs in front of them while deciding. */
function requestDetails(req: AccessRequest, targets: Target[]) {
  const target = targets.find((t) => t.id === req.target_id);
  const files = target?.protocol === 'ssh' ? readFileTransfer(target.metadata) : 'off';
  return [
    { label: 'Requester', value: req.requester_email },
    { label: 'Reason', value: req.reason },
    { label: 'Ticket', value: req.ticket_ref || 'None given' },
    { label: 'Duration', value: `${req.duration_minutes} minutes${req.starts_at ? `, from ${formatDateTime(req.starts_at)}` : ''}` },
    { label: 'Risk tier', value: `Tier ${req.target_eam_tier}` },
    ...(files === 'off' ? [] : [{ label: 'Copying files', value: FILE_TRANSFER_LABELS[files] }]),
  ];
}

export function RequestsView({
  user,
  allowSelfApproval,
  rdpGuacdEnabled,
  rdpTicketEnabled,
  sshBastionEnabled,
  refreshed,
  targets,
  initialNotice,
  onRefresh,
  onOpenSSH,
  onOpenRDP,
}: RequestsViewProps) {
  const dialog = useActionDialog();
  const [statusFilter, setStatusFilter] = useUrlState<string>('status', 'all', ['pending', 'approved', 'break_glass', 'denied', 'expired', 'revoked']);
  const [searchQuery, setSearchQuery] = useUrlState<string>('q', '');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [actionError, setActionError] = useState('');
  const [actionNotice, setActionNotice] = useState(initialNotice ?? '');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [cloneSource, setCloneSource] = useState<AccessRequest | null>(null);
  const [cloneDuration, setCloneDuration] = useState(15);
  const [cloneReason, setCloneReason] = useState('');
  const [cloneTicket, setCloneTicket] = useState('');
  const [cloneBusy, setCloneBusy] = useState(false);
  const [rdpTicket, setRdpTicket] = useState<RDPLaunchTicket | null>(null);
  const [bastionTicket, setBastionTicket] = useState<SSHBastionTicket | null>(null);
  const [copiedBastion, setCopiedBastion] = useState('');
  const [cliTicket, setCliTicket] = useState<CLITicket | null>(null);
  const [copiedCLI, setCopiedCLI] = useState(false);
  const timersRef = useRef(createTimerRegistry());

  useEffect(() => {
    const timers = timersRef.current;
    return () => timers.clearAll();
  }, []);

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  const copyCommandSafe = async (text: string, onCopied: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onCopied(true);
      timersRef.current.schedule(`copy-${text.slice(0, 16)}`, () => onCopied(false), 2000);
    } catch {
      setActionError('The browser did not allow copying. Select the text and copy it yourself.');
    }
  };

  const canApprove = user.role === 'approver' || user.role === 'admin';
  const canReviewBreakGlass = user.role === 'approver' || user.role === 'auditor' || user.role === 'admin';
  const filters = JSON.stringify([statusFilter, searchQuery.trim()]);
  const list = useServerList(
    async (limit) => {
      const emergency = statusFilter === 'break_glass';
      const res = await api.listRequests({ status: emergency || statusFilter === 'all' ? '' : statusFilter, emergency, q: searchQuery.trim(), limit });
      return { rows: res.requests, more: res.more };
    },
    filters,
    refreshed,
  );
  const filtered = sortRequestsForAction(list.rows ?? [], user.id);
  const selectablePending = requestsToDecide(filtered);

  const selectableSet = new Set(selectablePending.map((r) => r.id));
  const activeSelectedIds = selectedIds.filter((id) => selectableSet.has(id));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectAll = () => {
    if (activeSelectedIds.length === selectablePending.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(selectablePending.map((r) => r.id));
    }
  };

  const handleBulkDecision = async (decision: 'approve' | 'deny') => {
    if (activeSelectedIds.length === 0) return;
    setActionError('');
    setActionNotice('');
    const note = await dialog.prompt({
      title: `${decision === 'approve' ? 'Approve' : 'Deny'} ${activeSelectedIds.length === 1 ? '1 request' : `${activeSelectedIds.length} requests`}?`,
      description: decision === 'approve' ? 'Access starts as soon as you approve, unless a later start time was requested.' : 'The requesters see your reason.',
      label: decision === 'approve' ? 'Note (optional)' : 'Reason',
      placeholder: decision === 'approve' ? 'What you checked before approving' : 'Tell the requesters what to change',
      required: decision === 'deny',
      confirmLabel: decision === 'approve' ? 'Approve selected' : 'Deny selected',
      tone: decision === 'approve' ? 'success' : 'danger',
      maxLength: 500,
    });
    if (note === null) return;
    setBulkBusy(true);
    try {
      const res = await api.bulkDecideRequests(activeSelectedIds, decision, note);
      setSelectedIds([]);
      onRefresh();
      if (res.failed.length > 0) {
        setActionError(
          `${res.failed.length} of ${res.failed.length + res.succeeded.length} could not be ${decision === 'approve' ? 'approved' : 'denied'}: ${res.failed.map((f) => f.error).join('. ')}`
        );
      } else {
        setActionNotice(`${decision === 'approve' ? 'Approved' : 'Denied'} ${res.succeeded.length === 1 ? '1 request' : `${res.succeeded.length} requests`}.`);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The requests could not be changed. Try again.');
    } finally {
      setBulkBusy(false);
    }
  };

  const openCloneModal = (req: AccessRequest) => {
    setCloneSource(req);
    setCloneDuration(req.duration_minutes);
    setCloneReason(req.reason);
    setCloneTicket(req.ticket_ref ?? '');
    setActionError('');
    setActionNotice('');
  };

  const handleCloneSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cloneSource) return;
    setCloneBusy(true);
    setActionError('');
    try {
      await api.createRequest({
        target_id: cloneSource.target_id,
        duration_minutes: cloneDuration,
        reason: cloneReason,
        ticket_ref: cloneTicket || undefined,
      });
      setCloneSource(null);
      setActionNotice(`Request for ${cloneSource.target_name} sent.`);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The request could not be sent. Try again.');
    } finally {
      setCloneBusy(false);
    }
  };

  const handleReviewBreakGlass = async (req: AccessRequest) => {
    setActionError('');
    const note = await dialog.prompt({
      title: 'Review emergency use',
      description: `${req.requester_email} used emergency access to ${req.target_name} (${req.ticket_ref ?? 'no ticket'}).`,
      label: 'What you checked',
      placeholder: 'The ticket and the recording, and what you found',
      required: true,
      minLength: 10,
      maxLength: 500,
      confirmLabel: 'Save review',
      tone: 'warning',
    });
    if (note === null) return;
    try {
      await api.reviewBreakGlass(req.id, note);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The review could not be saved. Try again.');
    }
  };

  const handleApprove = async (req: AccessRequest) => {
    setActionError('');
    const note = await dialog.prompt({
      title: `Approve access to ${req.target_name}`,
      description:
        req.approvals_required > 1 && req.approvals_count + 1 < req.approvals_required
          ? 'A second approver must also approve before access starts.'
          : 'Access starts as soon as you approve, unless a later start time was requested.',
      details: requestDetails(req, targets),
      label: 'Note (optional)',
      placeholder: 'What you checked before approving',
      maxLength: 500,
      confirmLabel: 'Approve',
      tone: 'success',
    });
    if (note === null) return;
    try {
      await api.approveRequest(req.id, note);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The request could not be approved. Try again.');
    }
  };

  const handleDeny = async (req: AccessRequest) => {
    setActionError('');
    const note = await dialog.prompt({
      title: `Deny access to ${req.target_name}`,
      description: 'The requester sees your reason.',
      details: requestDetails(req, targets),
      label: 'Reason',
      placeholder: 'Tell the requester what to change',
      required: true,
      maxLength: 500,
      confirmLabel: 'Deny request',
      tone: 'danger',
    });
    if (note === null) return;
    try {
      await api.denyRequest(req.id, note);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The request could not be denied. Try again.');
    }
  };

  const handleCancel = async (req: AccessRequest) => {
    setActionError('');
    try {
      await api.cancelRequest(req.id);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The request could not be cancelled. Try again.');
    }
  };

  const handleRevoke = async (req: AccessRequest) => {
    setActionError('');
    const reason = await dialog.prompt({
      title: 'End this access now?',
      description: `${req.requester_email} loses access to ${req.target_name} straight away, and any open session ends.`,
      label: 'Reason (optional)',
      placeholder: 'The work finished early',
      maxLength: 500,
      confirmLabel: 'End access',
      tone: 'danger',
    });
    if (reason === null) return;
    try {
      await api.revokeRequest(req.id, reason);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The access could not be ended. Try again.');
    }
  };

  const handleExtend = async (req: AccessRequest) => {
    setActionError('');
    const res = await dialog.openDialog({
      title: `Give more time on ${req.target_name}`,
      description: `${req.requester_email} keeps the access longer, but not past the limit of the target.`,
      confirmLabel: 'Extend access',
      tone: 'default',
      numberField: {
        label: 'Extra minutes (5 to 60)',
        defaultValue: 15,
        min: 5,
        max: 60,
      },
      textField: {
        label: 'Reason',
        placeholder: 'Why more time is needed',
        required: true,
        maxLength: 500,
      },
    });
    if (res === null) return;
    try {
      await api.extendRequest(req.id, res.numberValue, res.text);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The access could not be extended. Try again.');
    }
  };

  const handleRDPTicket = async (req: AccessRequest) => {
    setActionError('');
    try {
      const res = await api.issueRDPTicket(req.id);
      setRdpTicket(res.ticket);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The file could not be made. Try again.');
    }
  };

  const handleBastionTicket = async (req: AccessRequest) => {
    setActionError('');
    setCopiedBastion('');
    try {
      const res = await api.issueSSHBastionTicket(req.id);
      setBastionTicket(res.ticket);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The command could not be made. Try again.');
    }
  };

  const handleKubeconfig = async (req: AccessRequest) => {
    setActionError('');
    setActionNotice('');
    try {
      const { kubeconfig } = await api.issueKubeconfig(req.id);
      downloadText(kubeconfig.filename, kubeconfig.kubeconfig, 'application/yaml');
      setActionNotice(
        `Downloaded ${kubeconfig.filename}. Run: kubectl --kubeconfig ${kubeconfig.filename} get pods. It stops working when this grant ends, and replaces any earlier download.`,
      );
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The kubeconfig could not be made. Try again.');
    }
  };

  const handleCLITicket = async (req: AccessRequest) => {
    setActionError('');
    try {
      const res = await api.issueCLITicket(req.id);
      setCliTicket(res.ticket);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'The ticket could not be made. Try again.');
    }
  };

  const downloadRDPFile = (ticket: RDPLaunchTicket) => {
    downloadText(`sliprail-${ticket.target_name}.rdp`, ticket.rdp_descriptor, 'application/x-rdp');
  };

  return (
    <div className="space-y-4">
      <PageHeader title="Requests">
        {user.role !== 'operator' && (
          <a href="/api/v1/requests/export" className="btn">
            <Download />
            Export CSV
          </a>
        )}
      </PageHeader>

      {list.error && <Notice tone="bad">{list.error}</Notice>}
      {actionError && (
        <Notice tone="bad" onDismiss={() => setActionError('')}>
          {actionError}
        </Notice>
      )}
      {actionNotice && (
        <Notice tone="good" onDismiss={() => setActionNotice('')}>
          {actionNotice}
        </Notice>
      )}

      {/* The choices for selected requests take the place of the filters, so that the list does not move. */}
      {canApprove && activeSelectedIds.length > 0 ? (
        <div className="flex min-h-9 flex-wrap items-center gap-2">
          <span className="mr-2 text-sm font-medium text-slate-900">
            {activeSelectedIds.length === 1 ? '1 request selected' : `${activeSelectedIds.length} requests selected`}
          </span>
          <button type="button" disabled={bulkBusy} onClick={() => void handleBulkDecision('approve')} className="btn btn-primary">
            Approve selected
          </button>
          <button type="button" disabled={bulkBusy} onClick={() => void handleBulkDecision('deny')} className="btn btn-warn">
            Deny selected
          </button>
          <button type="button" onClick={() => setSelectedIds([])} className="btn">
            Cancel
          </button>
        </div>
      ) : (
        <div className="flex min-h-9 flex-wrap items-center gap-2">
          <SearchField label="Search requests" value={searchQuery} onChange={setSearchQuery} placeholder="Target, person, ticket, or reason" />
          <select aria-label="Status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="field">
            <option value="all">Any status</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="break_glass">Emergency access</option>
            <option value="denied">Denied</option>
            <option value="expired">Expired</option>
            <option value="revoked">Revoked</option>
          </select>
        </div>
      )}

      <div className="bg-white rounded-xl border border-slate-200 overflow-x-auto">
        <table className="stack-table w-full text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
            <tr>
              {canApprove && (
                <th className="w-9 px-3 py-3 text-center">
                  <input
                    type="checkbox"
                    aria-label="Select all reviewable pending requests"
                    disabled={selectablePending.length === 0}
                    checked={selectablePending.length > 0 && activeSelectedIds.length === selectablePending.length}
                    onChange={toggleSelectAll}
                    className="rounded border-slate-300"
                  />
                </th>
              )}
              <th className="text-left px-5 py-3">Target</th>
              <th className="text-left px-5 py-3">Person and reason</th>
              <th className="text-left px-5 py-3">Time</th>
              <th className="text-left px-5 py-3">Status</th>
              <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.map((req) => {
              const isOwn = req.requester_id === user.id;
              const alreadyApprovedByMe = Boolean(req.approvals?.some((a) => a.reviewer_id === user.id));
              const blockedSelfApprove = isOwn && !allowSelfApproval;
              const isScheduledFuture = isScheduledFutureRequest(req, nowMs);
              const isOverduePending = isOverduePendingRequest(req, nowMs);
              return (
                <tr key={req.id}>
                  {canApprove && (
                    <td className={`px-3 py-3 text-center ${selectableSet.has(req.id) ? '' : 'stack-hide'}`}>
                      {selectableSet.has(req.id) ? (
                        <input
                          type="checkbox"
                          aria-label={`Select request for ${req.target_name}`}
                          checked={activeSelectedIds.includes(req.id)}
                          onChange={() => toggleSelect(req.id)}
                          className="rounded border-slate-300"
                        />
                      ) : null}
                    </td>
                  )}
                  <td className="px-5 py-3">
                    <div className="font-medium text-slate-900 wide:whitespace-nowrap">{req.target_name}</div>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1">
                      <ProtocolBadge protocol={req.target_protocol} />
                      <TierBadge tier={req.target_eam_tier} />
                      {req.is_break_glass && (
                        <span className="rounded-md bg-rose-700 px-1.5 text-2xs font-medium leading-5 text-white">
                          Emergency
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-5 py-3 max-w-md">
                    <div className="font-medium text-slate-900 text-xs">{req.requester_email}</div>
                    <div className="text-xs text-slate-700 mt-0.5">{req.reason}</div>
                    {req.ticket_ref && <div className="mt-0.5 font-mono text-2xs text-slate-600">{req.ticket_ref}</div>}
                    {req.approvals_required > 1 && !req.is_break_glass && (
                      <div className="mt-1 text-xs text-slate-600">
                        {req.approvals_count} of {req.approvals_required} approvals
                        {req.approvals && req.approvals.length > 0 && `, from ${req.approvals.map((a) => a.reviewer_email).join(' and ')}`}
                      </div>
                    )}
                    {req.status === 'pending' && req.approvers && !req.can_decide && (
                      <div className="mt-1 text-xs text-slate-600">Waiting for {describePrincipals(req.approvers)}</div>
                    )}
                    {req.is_break_glass && (
                      <div className={`mt-1 text-xs ${req.break_glass_reviewed_at ? 'text-slate-600' : 'font-medium text-rose-700'}`}>
                        {req.break_glass_reviewed_at ? `Reviewed by ${req.break_glass_reviewed_by}: ${req.break_glass_review_note}` : 'Nobody has reviewed this use yet'}
                      </div>
                    )}
                    {req.reviewer_email && !req.is_break_glass && (
                      <div className="mt-1 text-xs text-slate-600">
                        {req.status === 'denied' ? 'Denied' : 'Approved'} by {req.reviewer_email}
                        {req.review_note && req.status !== 'revoked' ? `: ${req.review_note}` : ''}
                      </div>
                    )}
                    {req.status === 'revoked' && req.review_note && <div className="mt-1 text-xs text-slate-600">Ended early: {req.review_note}</div>}
                  </td>
                  <td className="px-5 py-3 text-xs">
                    <div className="font-medium text-slate-800">{req.duration_minutes} min</div>
                    <div className="mt-0.5 whitespace-nowrap text-slate-600 tabular-nums">
                      {isScheduledFuture && req.starts_at
                        ? `Starts ${formatDateTime(req.starts_at)}`
                        : req.status === 'approved' && req.expires_at
                          ? `${formatRemaining(req.expires_at, nowMs)} left`
                          : formatDateTime(req.created_at)}
                    </div>
                  </td>
                  <td className="px-5 py-3">
                    <StatusBadge status={req.status} />
                    {isOverduePending && <div className="pl-4 text-xs text-amber-800">Waiting over 30 minutes</div>}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <div className="inline-flex flex-wrap justify-end gap-1.5 wide:flex-nowrap">
                      {req.status === 'pending' && canApprove && (req.can_decide || isOwn || alreadyApprovedByMe) && (
                        <>
                          <button
                            type="button"
                            disabled={blockedSelfApprove || alreadyApprovedByMe}
                            title={
                              blockedSelfApprove
                                ? 'Someone else must approve your request'
                                : alreadyApprovedByMe
                                ? 'You have approved it. It needs one more approver.'
                                : undefined
                            }
                            onClick={() => handleApprove(req)}
                            className="btn btn-sm"
                          >
                            {alreadyApprovedByMe ? 'You approved' : 'Approve'}
                          </button>
                          {req.can_decide && (
                            <button type="button" onClick={() => handleDeny(req)} className="btn btn-warn btn-sm">
                              Deny
                            </button>
                          )}
                        </>
                      )}
                      {req.is_break_glass && !req.break_glass_reviewed_at && canReviewBreakGlass && !isOwn && (
                        <button
                          type="button"
                          onClick={() => handleReviewBreakGlass(req)}
                          className="btn btn-sm"
                        >
                          Review emergency use
                        </button>
                      )}
                      {req.status === 'pending' && isOwn && (
                        <button
                          type="button"
                          onClick={() => handleCancel(req)}
                          className="btn btn-sm"
                        >
                          Cancel
                        </button>
                      )}
                      {req.status === 'approved' && isOwn && req.target_protocol === 'ssh' && (
                        <>
                          <button
                            type="button"
                            disabled={isScheduledFuture}
                            title={
                              isScheduledFuture && req.starts_at
                                ? `Your access starts ${formatDateTime(req.starts_at)}`
                                : undefined
                            }
                            onClick={() => onOpenSSH(req)}
                            className="btn btn-primary btn-sm"
                          >
                            <Terminal className="w-3.5 h-3.5" />
                            {isScheduledFuture ? 'Scheduled' : 'Open terminal'}
                          </button>
                          {sshBastionEnabled && (
                            <button
                              type="button"
                              disabled={isScheduledFuture}
                              onClick={() => void handleBastionTicket(req)}
                              className="btn btn-sm"
                              title={
                                isScheduledFuture && req.starts_at
                                  ? `Your access starts ${formatDateTime(req.starts_at)}`
                                  : 'Connect from your own terminal. The session is still recorded.'
                              }
                            >
                              <Terminal className="w-3.5 h-3.5" />
                              Use my SSH client
                            </button>
                          )}
                        </>
                      )}
                      {req.status === 'approved' && isOwn && req.target_protocol === 'rdp' && (
                        <>
                          {rdpGuacdEnabled && (
                            <button
                              type="button"
                              disabled={isScheduledFuture}
                              onClick={() => onOpenRDP(req)}
                              className="btn btn-primary btn-sm"
                            >
                              <Monitor className="w-3.5 h-3.5" />
                              {isScheduledFuture ? 'Scheduled' : 'Open desktop'}
                            </button>
                          )}
                          {!rdpGuacdEnabled && !rdpTicketEnabled && (
                            <span className="text-xs text-amber-800">Remote desktop is not set up on this server. Ask an administrator.</span>
                          )}
                          {rdpTicketEnabled && <button
                            type="button"
                            disabled={isScheduledFuture}
                            onClick={() => handleRDPTicket(req)}
                            className={rdpGuacdEnabled ? 'btn btn-sm' : 'btn btn-sm btn-primary'}
                          >
                            <Monitor className="w-3.5 h-3.5" />
                            Get .rdp file
                          </button>}
                        </>
                      )}
                      {req.status === 'approved' && isOwn && req.target_protocol === 'kubernetes' && (
                        <button
                          type="button"
                          disabled={isScheduledFuture}
                          onClick={() => void handleKubeconfig(req)}
                          className="btn btn-primary btn-sm"
                        >
                          <Download className="w-3.5 h-3.5" />
                          {isScheduledFuture ? 'Scheduled' : 'Download kubeconfig'}
                        </button>
                      )}
                      {req.status === 'approved' && isOwn && req.target_protocol === 'cloud_cli' && (
                        <button
                          type="button"
                          disabled={isScheduledFuture}
                          onClick={() => handleCLITicket(req)}
                          className="btn btn-sm"
                        >
                          <Ticket className="w-3.5 h-3.5" />
                          {isScheduledFuture ? 'Scheduled' : 'Get CLI ticket'}
                        </button>
                      )}
                      {req.status === 'approved' && canApprove && (
                        <>
                          {!req.is_break_glass && (req.can_decide || blockedSelfApprove) && (
                            <button
                              type="button"
                              disabled={blockedSelfApprove}
                              title={
                                blockedSelfApprove
                                  ? 'Someone else must give you more time'
                                  : undefined
                              }
                              onClick={() => handleExtend(req)}
                              className="btn btn-sm"
                            >
                              Extend
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleRevoke(req)}
                            className="btn btn-warn btn-sm"
                          >
                            Revoke
                          </button>
                        </>
                      )}
                      {isOwn &&
                        !req.is_break_glass &&
                        (req.status === 'expired' ||
                          req.status === 'revoked' ||
                          req.status === 'denied' ||
                          req.status === 'cancelled') && (
                          <button
                            type="button"
                            onClick={() => openCloneModal(req)}
                            className="btn btn-sm"
                          >
                            Ask again
                          </button>
                        )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {(list.failed || list.rows?.length === 0) && (
              <tr>
                <td colSpan={canApprove ? 6 : 5} className="px-5 py-8 text-center text-slate-500 text-sm">
                  {list.failed ? 'The requests could not be loaded.' : filters === JSON.stringify(['all', '']) ? 'Requests appear here. To make one, open Targets.' : 'No requests match.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <ListEnd more={list.more} tooMany={list.tooMany} onMore={list.showMore} />
      </div>

      {cloneSource && (
        <Dialog title={`Ask again for access to ${cloneSource.target_name}`} onClose={() => setCloneSource(null)}>
          <form onSubmit={handleCloneSubmit} className="space-y-4">
            <label className="block">
              <span className="field-label">Minutes</span>
              <input required type="number" min={5} max={240} value={cloneDuration} onChange={(e) => setCloneDuration(Number(e.target.value))} className="field w-full" />
            </label>
            <label className="block">
              <span className="field-label">Ticket number</span>
              <input value={cloneTicket} onChange={(e) => setCloneTicket(e.target.value)} placeholder="CHG-2026-0412" className="field w-full" />
            </label>
            <label className="block">
              <span className="field-label">Why do you need access?</span>
              <textarea required rows={3} value={cloneReason} onChange={(e) => setCloneReason(e.target.value)} className="field h-auto w-full py-2" />
            </label>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setCloneSource(null)} className="btn">
                Cancel
              </button>
              <button type="submit" disabled={cloneBusy} className="btn btn-primary">
                {cloneBusy ? 'Sending...' : 'Request access'}
              </button>
            </div>
          </form>
        </Dialog>
      )}

      {bastionTicket && (
        <Dialog wide title={`Connect to ${bastionTicket.target_name}`} onClose={() => setBastionTicket(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-700">
              {bastionTicket.sftp_command ? 'Run one of these commands' : 'Run this command'} in your own terminal within 2 minutes. It works once. The session is
              recorded, and an approver can watch or end it.
            </p>
            {[
              { label: 'Open a terminal', command: bastionTicket.ssh_command },
              ...(bastionTicket.sftp_command
                ? [{ label: `Copy files (${FILE_TRANSFER_LABELS[bastionTicket.file_transfer ?? 'off'].toLowerCase()})`, command: bastionTicket.sftp_command }]
                : []),
            ].map(({ label, command }) => (
              <CommandBox key={label} label={label} command={command} copied={copiedBastion === command} onCopy={() => void copyCommandSafe(command, (done) => setCopiedBastion(done ? command : ''))} />
            ))}
            {bastionTicket.host_fingerprint && (
              <p className="text-xs text-slate-600">
                If ssh asks you to confirm the host key, it must be <span className="break-all font-mono text-2xs text-slate-900">{bastionTicket.host_fingerprint}</span>
              </p>
            )}
          </div>
        </Dialog>
      )}

      {rdpTicket && (
        <Dialog title={`Open ${rdpTicket.target_name} in your own app`} onClose={() => setRdpTicket(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{rdpTicket.notice}</p>
            <Facts
              rows={[
                ['Gateway', rdpTicket.gateway_host],
                ['Works until', formatDateTime(rdpTicket.expires_at)],
              ]}
            />
            <div className="flex justify-end">
              <button type="button" onClick={() => downloadRDPFile(rdpTicket)} className="btn btn-primary">
                <Download />
                Download .rdp file
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {cliTicket && (
        <Dialog wide title={`Use ${cliTicket.target_name}`} onClose={() => setCliTicket(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{cliTicket.notice}</p>
            <CommandBox label="Command" command={cliTicket.command} copied={copiedCLI} onCopy={() => void copyCommandSafe(cliTicket.command, setCopiedCLI)} />
            <Facts
              rows={[
                ['Account', cliTicket.principal],
                ['Works until', formatDateTime(cliTicket.expires_at)],
                ['Signature', cliTicket.signature],
              ]}
            />
          </div>
        </Dialog>
      )}
    </div>
  );
}

function CommandBox({ label, command, copied, onCopy }: { label: string; command: string; copied: boolean; onCopy: () => void }) {
  return (
    <div>
      <div className="mb-1.5 flex items-end justify-between gap-2">
        <span className="text-xs font-medium text-slate-800">{label}</span>
        <button type="button" aria-label={`Copy command: ${label}`} onClick={onCopy} className="btn btn-sm">
          {copied ? <Check /> : <Copy />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="select-all whitespace-pre-wrap break-all rounded-lg bg-slate-100 px-3 py-2.5 font-mono text-xs text-slate-900">{command}</pre>
    </div>
  );
}

function Facts({ rows }: { rows: [string, string | undefined][] }) {
  return (
    <dl className="grid gap-x-4 gap-y-1.5 text-sm sm:grid-cols-[7rem_minmax(0,1fr)]">
      {rows
        .filter(([, value]) => value)
        .map(([name, value]) => (
          <Fragment key={name}>
            <dt className="text-slate-600">{name}</dt>
            <dd className="min-w-0 break-all text-slate-900">{value}</dd>
          </Fragment>
        ))}
    </dl>
  );
}
