export interface AuditExportFilters {
  action?: string;
  actor?: string;
  q?: string;
  sinceISO?: string;
  outcome?: string;
  severity?: string;
}

export function buildAuditExportURL(format: 'jsonl' | 'cef' | 'csv', filters: AuditExportFilters): string {
  const qs = new URLSearchParams({ format });
  if (filters.action?.trim()) qs.set('action', filters.action.trim());
  if (filters.actor?.trim()) qs.set('actor', filters.actor.trim());
  if (filters.q?.trim()) qs.set('q', filters.q.trim());
  if (filters.sinceISO?.trim()) qs.set('since', filters.sinceISO.trim());
  if (filters.outcome?.trim()) qs.set('outcome', filters.outcome.trim());
  if (filters.severity?.trim()) qs.set('severity', filters.severity.trim());
  return `/api/v1/audit/export?${qs.toString()}`;
}

export function validateArchiveDateRange(sinceDate: string, untilDate: string): string {
  const s = sinceDate.trim();
  const u = untilDate.trim();
  if (s && u && u < s) {
    return 'End date must not be earlier than start date.';
  }
  return '';
}

export function buildAuditArchiveURL(sinceDate: string, untilDate: string): string {
  const qs = new URLSearchParams();
  if (sinceDate.trim()) qs.set('since', sinceDate.trim());
  if (untilDate.trim()) qs.set('until', untilDate.trim());
  const enc = qs.toString();
  return enc ? `/api/v1/audit/archive?${enc}` : '/api/v1/audit/archive';
}
