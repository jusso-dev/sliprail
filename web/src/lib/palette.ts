import type { AccessRequest, Target, User } from '../types';
import type { ConsoleTab } from './shortcuts';

export type PaletteAction =
  | { type: 'tab'; tab: ConsoleTab }
  | { type: 'open_ssh'; request: AccessRequest }
  | { type: 'open_rdp'; request: AccessRequest }
  | { type: 'refresh' }
  | { type: 'open_security' }
  | { type: 'open_shortcuts' };

export interface PaletteItem {
  id: string;
  group: 'Your access' | 'Pages' | 'Targets' | 'Actions';
  title: string;
  subtitle: string;
  keywords: string;
  action: PaletteAction;
}

const TAB_DESCRIPTIONS: Record<ConsoleTab, { label: string; subtitle: string; keywords: string }> = {
  overview: { label: 'Overview', subtitle: 'What is waiting, what is open, and recent activity', keywords: 'home dashboard summary analytics' },
  targets: { label: 'Targets', subtitle: 'Servers, clusters, and cloud accounts', keywords: 'hosts servers ssh rdp inventory blaktail' },
  requests: { label: 'Requests', subtitle: 'Ask for access, and decide on requests', keywords: 'jit approve deny break glass ticket' },
  sessions: { label: 'Sessions', subtitle: 'Watch, end, and play back sessions, and set command rules', keywords: 'recordings playback transcript policies kill' },
  vault: { label: 'Credentials', subtitle: 'Passwords, keys, tokens, and SSH certificates', keywords: 'secrets keys ssh ca certificate krl rotate vault keyring azure' },
  users: { label: 'Users', subtitle: 'Accounts, roles, access reviews, and API tokens', keywords: 'accounts mfa unlock tokens rbac' },
  audit: { label: 'Audit log', subtitle: 'Everything that happened, with a check for tampering', keywords: 'logs siem sentinel wedgetail cef verify' },
  compliance: { label: 'Compliance', subtitle: 'Evidence for the Essential Eight, ASD Essentials, and the ISM', keywords: 'essential eight asd essentials ism cps234 report doctor html' },
};

export function buildPaletteItems(opts: {
  user: User;
  visibleTabs: readonly ConsoleTab[];
  targets: Target[];
  requests: AccessRequest[];
  nowMs?: number;
}): PaletteItem[] {
  const nowMs = opts.nowMs ?? Date.now();
  const items: PaletteItem[] = [];

  // 1. Caller's currently active approved SSH/RDP grants for one-keystroke session launch.
  for (const req of opts.requests) {
    if (req.status !== 'approved' || req.requester_id !== opts.user.id) continue;
    if (req.starts_at && Date.parse(req.starts_at) > nowMs) continue;
    if (req.expires_at && Date.parse(req.expires_at) <= nowMs) continue;
    if (req.target_protocol === 'ssh') {
      items.push({
        id: `launch-ssh-${req.id}`,
        group: 'Your access',
        title: `Connect to ${req.target_name}`,
        subtitle: req.ticket_ref ? `SSH, ${req.ticket_ref}` : 'SSH',
        keywords: `ssh terminal connect launch ${req.target_name} ${req.ticket_ref ?? ''} ${req.reason}`,
        action: { type: 'open_ssh', request: req },
      });
    } else if (req.target_protocol === 'rdp') {
      items.push({
        id: `launch-rdp-${req.id}`,
        group: 'Your access',
        title: `Connect to ${req.target_name}`,
        subtitle: req.ticket_ref ? `Remote desktop, ${req.ticket_ref}` : 'Remote desktop',
        keywords: `rdp console windows connect launch ${req.target_name} ${req.ticket_ref ?? ''}`,
        action: { type: 'open_rdp', request: req },
      });
    }
  }

  // 2. Role-visible console tabs.
  for (const tab of opts.visibleTabs) {
    const meta = TAB_DESCRIPTIONS[tab];
    items.push({
      id: `tab-${tab}`,
      group: 'Pages',
      title: meta.label,
      subtitle: meta.subtitle,
      keywords: `${tab} ${meta.label} ${meta.keywords}`,
      action: { type: 'tab', tab },
    });
  }

  // 3. Enabled targets for rapid lookup.
  for (const t of opts.targets) {
    items.push({
      id: `target-${t.id}`,
      group: 'Targets',
      title: t.name,
      subtitle: `${t.hostname}${t.enabled ? '' : ', paused'}`,
      keywords: `${t.name} ${t.hostname} ${t.protocol} tier${t.eam_tier} ${t.environment} ${(t.tags ?? []).join(' ')} ${t.blaktail_node ?? ''}`,
      action: { type: 'tab', tab: 'targets' },
    });
  }

  // 4. Quick console actions.
  items.push(
    {
      id: 'action-refresh',
      group: 'Actions',
      title: 'Refresh now',
      subtitle: '',
      keywords: 'refresh sync reload workspace',
      action: { type: 'refresh' },
    },
    {
      id: 'action-security',
      group: 'Actions',
      title: 'Password and MFA',
      subtitle: 'And where you are signed in',
      keywords: 'mfa totp password sessions security profile',
      action: { type: 'open_security' },
    },
    {
      id: 'action-shortcuts',
      group: 'Actions',
      title: 'Keyboard shortcuts',
      subtitle: '',
      keywords: 'help keyboard shortcuts keys',
      action: { type: 'open_shortcuts' },
    }
  );

  return items;
}

export function filterPaletteItems(items: PaletteItem[], query: string, limit = 12): PaletteItem[] {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) {
    return items.slice(0, limit);
  }
  const matched: PaletteItem[] = [];
  for (const item of items) {
    const haystack = `${item.title} ${item.subtitle} ${item.group} ${item.keywords}`.toLowerCase();
    if (tokens.every((tok) => haystack.includes(tok))) {
      matched.push(item);
      if (matched.length >= limit) break;
    }
  }
  return matched;
}
