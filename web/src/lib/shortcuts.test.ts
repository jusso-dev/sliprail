import { describe, expect, it } from 'vitest';
import {
  isEditableTarget,
  resolveAllowedTab,
  resolveShortcutAction,
  visibleTabsForRole,
  type ConsoleTab,
} from './shortcuts';

const ADMIN_TABS: readonly ConsoleTab[] = [
  'overview',
  'targets',
  'requests',
  'sessions',
  'vault',
  'users',
  'audit',
  'compliance',
];
const OPERATOR_TABS: readonly ConsoleTab[] = ['overview', 'targets', 'requests', 'sessions'];

describe('console keyboard shortcuts', () => {
  it('identifies editable form elements safely', () => {
    expect(isEditableTarget({ tagName: 'INPUT' })).toBe(true);
    expect(isEditableTarget({ tagName: 'textarea' })).toBe(true);
    expect(isEditableTarget({ tagName: 'SELECT' })).toBe(true);
    expect(isEditableTarget({ tagName: 'DIV', isContentEditable: true })).toBe(true);
    expect(isEditableTarget({ tagName: 'BUTTON' })).toBe(false);
    expect(isEditableTarget(null)).toBe(false);
  });

  it('never intercepts keys during live interactive SSH/RDP sessions or form typing', () => {
    expect(
      resolveShortcutAction({ key: '1' }, ADMIN_TABS, { interactiveSessionActive: true, editableTarget: false })
    ).toBeNull();
    expect(
      resolveShortcutAction({ key: 'Escape' }, ADMIN_TABS, { interactiveSessionActive: true, editableTarget: false })
    ).toBeNull();
    expect(
      resolveShortcutAction({ key: 'r' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: true })
    ).toBeNull();
    expect(
      resolveShortcutAction({ key: '?' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: true })
    ).toBeNull();
  });

  it('ignores browser modifier combos like Cmd+R or Ctrl+1', () => {
    expect(
      resolveShortcutAction({ key: 'r', metaKey: true }, ADMIN_TABS, {
        interactiveSessionActive: false,
        editableTarget: false,
      })
    ).toBeNull();
    expect(
      resolveShortcutAction({ key: '1', ctrlKey: true }, ADMIN_TABS, {
        interactiveSessionActive: false,
        editableTarget: false,
      })
    ).toBeNull();
  });

  it('maps role-visible numeric tabs, refresh, help toggle, and Escape cleanly', () => {
    expect(
      resolveShortcutAction({ key: '2' }, OPERATOR_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toEqual({ type: 'select_tab', tab: 'targets' });
    // Operator only has 4 tabs; pressing 7 must NOT jump to Audit.
    expect(
      resolveShortcutAction({ key: '7' }, OPERATOR_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toBeNull();
    // Admin pressing 8 jumps to E8 & ISM Compliance.
    expect(
      resolveShortcutAction({ key: '8' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toEqual({ type: 'select_tab', tab: 'compliance' });
    expect(
      resolveShortcutAction({ key: '?' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toEqual({ type: 'toggle_help' });
    expect(
      resolveShortcutAction({ key: 'r' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toEqual({ type: 'refresh' });
    expect(
      resolveShortcutAction({ key: 'Escape' }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: true })
    ).toEqual({ type: 'close_overlays' });
    expect(
      resolveShortcutAction({ key: 'k', metaKey: true }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: true })
    ).toEqual({ type: 'toggle_palette' });
    expect(
      resolveShortcutAction({ key: 'K', ctrlKey: true }, ADMIN_TABS, { interactiveSessionActive: false, editableTarget: false })
    ).toEqual({ type: 'toggle_palette' });
    // Never steal Ctrl+K inside a live interactive SSH terminal!
    expect(
      resolveShortcutAction({ key: 'k', ctrlKey: true }, ADMIN_TABS, { interactiveSessionActive: true, editableTarget: false })
    ).toBeNull();
  });

  it('computes role-visible tabs and falls back to overview for unpermitted deep links', () => {
    expect(visibleTabsForRole('operator')).toEqual(['overview', 'targets', 'requests', 'sessions']);
    expect(visibleTabsForRole('approver')).toEqual(['overview', 'targets', 'requests', 'sessions', 'vault', 'audit']);
    expect(visibleTabsForRole('auditor')).toEqual(ADMIN_TABS);
    expect(visibleTabsForRole('admin')).toEqual(ADMIN_TABS);

    expect(resolveAllowedTab('audit', 'operator')).toBe('overview');
    expect(resolveAllowedTab('compliance', 'approver')).toBe('overview');
    expect(resolveAllowedTab('audit', 'approver')).toBe('audit');
    expect(resolveAllowedTab('users', 'auditor')).toBe('users');
    expect(resolveAllowedTab('compliance', 'admin')).toBe('compliance');
  });
});
