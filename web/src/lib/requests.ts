import type { AccessRequest } from '../types';

export const DEFAULT_APPROVAL_SLA_MINUTES = 30;

/** The requests that you can approve or deny now. */
export function requestsToDecide(requests: AccessRequest[]): AccessRequest[] {
  return requests.filter((r) => r.status === 'pending' && r.can_decide);
}

export function isOverduePendingRequest(
  req: Pick<AccessRequest, 'status' | 'created_at'>,
  nowMs: number,
  slaMinutes = DEFAULT_APPROVAL_SLA_MINUTES
): boolean {
  if (req.status !== 'pending') return false;
  const createdMs = Date.parse(req.created_at);
  if (Number.isNaN(createdMs)) return false;
  return nowMs - createdMs >= slaMinutes * 60 * 1000;
}

export function isScheduledFutureRequest(
  req: Pick<AccessRequest, 'starts_at'>,
  nowMs: number
): boolean {
  if (!req.starts_at) return false;
  const startsMs = Date.parse(req.starts_at);
  if (Number.isNaN(startsMs)) return false;
  return startsMs > nowMs;
}

/** Puts what needs action first: your own usable access, then what you can decide, then what waits for others. */
export function sortRequestsForAction(requests: AccessRequest[], userId: string): AccessRequest[] {
  const rank = (r: AccessRequest) => {
    if (r.status === 'approved' && r.requester_id === userId) return 0;
    if (r.status === 'pending') return r.can_decide ? 1 : 2;
    if (r.status === 'approved') return 3;
    return 4;
  };
  return requests
    .map((request, index) => ({ request, index }))
    .sort((a, b) => rank(a.request) - rank(b.request) || a.index - b.index)
    .map(({ request }) => request);
}
