import { describe, expect, it } from 'vitest';
import type { AccessRequest, Target, User } from '../types';
import { buildPaletteItems, filterPaletteItems } from './palette';

const alice: User = {
  id: 'u-alice',
  email: 'alice@acme.demo',
  display_name: 'Alice Operator',
  role: 'operator',
  auth_provider: 'local',
  enabled: true,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const sshTarget: Target = {
  id: 't1',
  name: 'syd-prod-bastion-01',
  protocol: 'ssh',
  hostname: '10.0.0.10',
  port: 22,
  environment: 'production',
  eam_tier: 0,
  network_path: 'blaktail',
  max_duration_minutes: 30,
  require_approval: true,
  approvals_required: 1,
  allow_break_glass: true,
  require_ticket: true,
  tags: ['sydney', 'payments'],
  enabled: true,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

describe('command palette helpers', () => {
  it('surfaces only caller active non-expired non-future grants for instant launch', () => {
    const now = Date.parse('2026-12-25T10:00:00Z');
    const reqs: AccessRequest[] = [
      {
        id: 'r-active',
        target_id: 't1',
        target_name: 'syd-prod-bastion-01',
        target_protocol: 'ssh',
        target_eam_tier: 0,
        target_environment: 'production',
        requester_id: 'u-alice',
        requester_email: 'alice@acme.demo',
        duration_minutes: 15,
        reason: 'Patch',
        ticket_ref: 'CHG-123',
        status: 'approved',
        approvals_required: 1,
        approvals_count: 1,
        is_break_glass: false,
        created_at: '2026-12-25T09:50:00Z',
        expires_at: '2026-12-25T10:15:00Z',
      },
      {
        id: 'r-future',
        target_id: 't1',
        target_name: 'syd-future',
        target_protocol: 'ssh',
        target_eam_tier: 0,
        target_environment: 'production',
        requester_id: 'u-alice',
        requester_email: 'alice@acme.demo',
        duration_minutes: 15,
        reason: 'Maintenance',
        status: 'approved',
        approvals_required: 1,
        approvals_count: 1,
        is_break_glass: false,
        created_at: '2026-12-25T09:50:00Z',
        starts_at: '2026-12-25T12:00:00Z',
        expires_at: '2026-12-25T12:15:00Z',
      },
      {
        id: 'r-other-user',
        target_id: 't1',
        target_name: 'syd-other',
        target_protocol: 'ssh',
        target_eam_tier: 0,
        target_environment: 'production',
        requester_id: 'u-bob',
        requester_email: 'bob@acme.demo',
        duration_minutes: 15,
        reason: 'Other',
        status: 'approved',
        approvals_required: 1,
        approvals_count: 1,
        is_break_glass: false,
        created_at: '2026-12-25T09:50:00Z',
        expires_at: '2026-12-25T10:15:00Z',
      },
    ];

    const items = buildPaletteItems({
      user: alice,
      visibleTabs: ['overview', 'targets', 'requests', 'sessions'],
      targets: [sshTarget],
      requests: reqs,
      nowMs: now,
    });

    const launches = items.filter((i) => i.group === 'Your access');
    expect(launches).toHaveLength(1);
    expect(launches[0].id).toBe('launch-ssh-r-active');
  });

  it('filters multi-token queries across titles, tags, and keywords', () => {
    const items = buildPaletteItems({
      user: alice,
      visibleTabs: ['overview', 'targets', 'requests', 'sessions', 'vault', 'compliance'],
      targets: [sshTarget],
      requests: [],
    });

    expect(filterPaletteItems(items, 'payments sydney').map((i) => i.id)).toEqual(['target-t1']);
    expect(filterPaletteItems(items, 'essential eight').map((i) => i.id)).toEqual(['tab-compliance']);
    expect(filterPaletteItems(items, 'asd essentials').map((i) => i.id)).toEqual(['tab-compliance']);
    expect(filterPaletteItems(items, 'totp mfa').map((i) => i.id)).toEqual(['action-security']);
  });
});
