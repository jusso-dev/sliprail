import type { Role } from '../types';

export type ConsoleTab = 'overview' | 'targets' | 'requests' | 'sessions' | 'vault' | 'users' | 'audit' | 'compliance';

export function visibleTabsForRole(role: Role): ConsoleTab[] {
  const tabs: ConsoleTab[] = ['overview', 'targets', 'requests', 'sessions'];
  if (role === 'admin' || role === 'approver' || role === 'auditor') {
    tabs.push('vault');
  }
  if (role === 'admin' || role === 'auditor') {
    tabs.push('users');
  }
  if (role === 'admin' || role === 'approver' || role === 'auditor') {
    tabs.push('audit');
  }
  if (role === 'admin' || role === 'auditor') {
    tabs.push('compliance');
  }
  return tabs;
}

export function resolveAllowedTab(requested: ConsoleTab, role: Role): ConsoleTab {
  const allowed = visibleTabsForRole(role);
  return allowed.includes(requested) ? requested : 'overview';
}

export type ShortcutAction =
  | { type: 'select_tab'; tab: ConsoleTab }
  | { type: 'toggle_palette' }
  | { type: 'toggle_help' }
  | { type: 'refresh' }
  | { type: 'close_overlays' };

export interface ShortcutKeyInput {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
}

export interface ShortcutTargetElement {
  tagName?: string;
  isContentEditable?: boolean;
}

export function isEditableTarget(el: ShortcutTargetElement | null | undefined): boolean {
  if (!el) return false;
  if (el.isContentEditable) return true;
  const tag = (el.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

export function resolveShortcutAction(
  event: ShortcutKeyInput,
  visibleTabs: readonly ConsoleTab[],
  opts: { interactiveSessionActive: boolean; editableTarget: boolean }
): ShortcutAction | null {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === 'k') {
    return opts.interactiveSessionActive ? null : { type: 'toggle_palette' };
  }
  if (event.ctrlKey || event.metaKey || event.altKey) {
    return null;
  }
  if (event.key === 'Escape') {
    return opts.interactiveSessionActive ? null : { type: 'close_overlays' };
  }
  if (opts.interactiveSessionActive || opts.editableTarget) {
    return null;
  }
  if (event.key === '?') {
    return { type: 'toggle_help' };
  }
  if (event.key === 'r' || event.key === 'R') {
    return { type: 'refresh' };
  }
  if (/^[1-9]$/.test(event.key)) {
    const idx = Number(event.key) - 1;
    const targetTab = visibleTabs[idx];
    if (targetTab) {
      return { type: 'select_tab', tab: targetTab };
    }
  }
  return null;
}
