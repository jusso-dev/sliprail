import { describe, expect, it } from 'vitest';
import type { AccessRequest } from '../types';
import {
  isOverduePendingRequest,
  isScheduledFutureRequest,
  requestsToDecide,
  sortRequestsForAction,
} from './requests';

function makeRequest(overrides: Partial<AccessRequest> = {}): AccessRequest {
  return {
    id: 'req-1',
    target_id: 'tgt-1',
    target_name: 'syd-prod-bastion-01',
    target_protocol: 'ssh',
    target_eam_tier: 0,
    target_environment: 'production',
    requester_id: 'u-alice',
    requester_email: 'alice@acme.demo',
    duration_minutes: 15,
    reason: 'Apply emergency patch',
    ticket_ref: 'CHG-2026-0412',
    status: 'pending',
    approvals_required: 1,
    approvals_count: 0,
    is_break_glass: false,
    created_at: '2026-12-25T10:00:00Z',
    ...overrides,
  };
}

describe('requests helpers', () => {
  it('puts usable access first, then requests waiting for a decision', () => {
    const order = sortRequestsForAction(
      [
        makeRequest({ id: 'old', status: 'expired' }),
        makeRequest({ id: 'someone-elses', status: 'approved', requester_id: 'u-bob' }),
        makeRequest({ id: 'waiting-1' }),
        makeRequest({ id: 'waiting-2' }),
        makeRequest({ id: 'yours-to-decide', can_decide: true }),
        makeRequest({ id: 'mine', status: 'approved' }),
      ],
      'u-alice',
    );
    expect(order.map((r) => r.id)).toEqual(['mine', 'yours-to-decide', 'waiting-1', 'waiting-2', 'someone-elses', 'old']);
  });

  it('offers only the pending requests that the server lets you decide', () => {
    const list = [
      makeRequest({ id: 'someone-elses-to-decide' }),
      makeRequest({ id: 'yours-to-decide', can_decide: true }),
      makeRequest({ id: 'yours-to-extend', status: 'approved', can_decide: true }),
    ];
    expect(requestsToDecide(list).map((r) => r.id)).toEqual(['yours-to-decide']);
  });

  it('detects pending SLA breaches (>30m) and scheduled future start times accurately', () => {
    const now = Date.parse('2026-12-25T10:35:00Z');
    expect(isOverduePendingRequest({ status: 'pending', created_at: '2026-12-25T10:00:00Z' }, now)).toBe(true);
    expect(isOverduePendingRequest({ status: 'pending', created_at: '2026-12-25T10:20:00Z' }, now)).toBe(false);
    expect(isOverduePendingRequest({ status: 'approved', created_at: '2026-12-25T09:00:00Z' }, now)).toBe(false);

    expect(isScheduledFutureRequest({ starts_at: '2026-12-25T12:00:00Z' }, now)).toBe(true);
    expect(isScheduledFutureRequest({ starts_at: '2026-12-25T10:00:00Z' }, now)).toBe(false);
    expect(isScheduledFutureRequest({ starts_at: undefined }, now)).toBe(false);
  });
});
