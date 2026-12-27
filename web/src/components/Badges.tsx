import type { Protocol, RequestStatus, Role, SessionStatus } from '../types';

type Tone = 'good' | 'warn' | 'bad' | 'plain';

const dots: Record<Tone, string> = { good: 'bg-emerald-600', warn: 'bg-amber-500', bad: 'bg-rose-600', plain: 'bg-slate-300' };

export const tierNames: Record<number, string> = { 0: 'Critical', 1: 'High', 2: 'Standard' };

/** Only Tier 0 stands out, because it is the one that people must not miss. */
export function TierBadge({ tier }: { tier: number }) {
  if (tier !== 0) return <span className="whitespace-nowrap text-xs text-slate-600">Tier {tier}</span>;
  return (
    <span title={tierNames[0]} className="inline-flex items-center whitespace-nowrap rounded-md border border-rose-200 bg-rose-50 px-1.5 text-2xs font-medium leading-5 text-rose-800">
      Tier 0<span className="sr-only">: {tierNames[0]}</span>
    </span>
  );
}

const protocolNames: Record<Protocol, string> = { ssh: 'SSH', rdp: 'RDP', kubernetes: 'Kubernetes', cloud_cli: 'Cloud CLI' };

export function ProtocolBadge({ protocol }: { protocol: Protocol }) {
  return <span className="whitespace-nowrap text-xs text-slate-600">{protocolNames[protocol] ?? protocol}</span>;
}

const tones: Record<string, Tone> = {
  approved: 'good',
  active: 'good',
  met: 'good',
  success: 'good',
  pending: 'warn',
  partial: 'warn',
  denied: 'bad',
  suspended: 'bad',
  revoked: 'bad',
  killed: 'bad',
  failed: 'bad',
  refused: 'bad',
  attention: 'bad',
};

const words: Record<string, string> = { killed: 'Ended early', external: 'Elsewhere', attention: 'Not met', partial: 'Partly met', disabled: 'Turned off' };

/** A state, as a dot and a word. The word carries the meaning, for people who cannot tell the colours apart. */
export function StatusBadge({ status }: { status: RequestStatus | SessionStatus | 'met' | 'partial' | 'attention' | string }) {
  const text = words[status] ?? status.replaceAll('_', ' ');
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs text-slate-800">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${dots[tones[status] ?? 'plain']}`} />
      {text.charAt(0).toUpperCase() + text.slice(1)}
    </span>
  );
}

export const roleNames: Record<Role, string> = { admin: 'Administrator', approver: 'Approver', auditor: 'Auditor', operator: 'Operator' };

export function RoleBadge({ role }: { role: Role }) {
  return <span className="text-sm text-slate-800">{roleNames[role] ?? role}</span>;
}
